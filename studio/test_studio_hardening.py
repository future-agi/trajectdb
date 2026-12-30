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
import signal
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
        # Fails loudly if checkout missing, checks cargo, passes --target-dir for relative & absolute
        # CARGO_TARGET_DIR, and resets LASTEXITCODE before checking exit code alone
        # (so native stderr output with exit code 0 does not fail under PowerShell 5.1).
        self.assertIn("TRAJECTDB_BUILD_LOCAL=1 requires a TrajectDB source checkout", ps1)
        self.assertIn("Get-Command cargo -ErrorAction SilentlyContinue", ps1)
        self.assertIn("--target-dir $targetDir", ps1)
        self.assertIn("[System.IO.Path]::IsPathRooted($cargoTargetDir)", ps1)
        self.assertIn("Join-Path $checkoutRoot $cargoTargetDir", ps1)
        self.assertGreaterEqual(ps1.count("$global:LASTEXITCODE = 1"), 2)
        self.assertGreaterEqual(ps1.count("if ($code -ne 0)"), 2)
        self.assertNotIn("(-not $ok)", ps1)
        self.assertNotIn("$?", ps1)

    def test_checkout_with_studio_unset_home_fails_before_replacing_binary_and_forwards_share_dir(self) -> None:
        ver = self._make_release("v1.13.2", "#!/bin/sh\necho 'trajectdb 1.13.2-new'\n", include_studio=False)
        fake_repo = self.tmpdir / "fake_checkout_studio"
        (fake_repo / "scripts").mkdir(parents=True)
        (fake_repo / "studio").mkdir(parents=True)
        (fake_repo / "Cargo.toml").write_text('[package]\nname = "trajectdb"\nversion = "0.0.0"\n', encoding="utf-8")
        shutil.copy2(INSTALL_SH, fake_repo / "scripts" / "install.sh")
        shutil.copy2(STUDIO_INSTALL_SH, fake_repo / "studio" / "install.sh")
        (fake_repo / "studio" / "server.py").write_text("#!/usr/bin/env python3\nprint('checkout-studio')\n", encoding="utf-8")
        (fake_repo / "studio" / "index.html").write_text("<html>checkout</html>\n", encoding="utf-8")

        install_dir = self.tmpdir / "co_bin"
        install_dir.mkdir()
        existing = install_dir / "trajectdb"
        existing.write_text("#!/bin/sh\necho 'existing-intact'\n", encoding="utf-8")
        existing.chmod(0o755)

        # Unset HOME without TRAJECTDB_STUDIO_SHARE_DIR must fail before download or replacing binary
        env_fail = os.environ.copy()
        env_fail.pop("HOME", None)
        env_fail.pop("TRAJECTDB_STUDIO_SHARE_DIR", None)
        env_fail.pop("TRAJECTDB_BUILD_LOCAL", None)
        env_fail["TRAJECTDB_VERSION"] = ver
        env_fail["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
        env_fail["INSTALL_DIR"] = str(install_dir)
        p_fail = subprocess.run(
            ["sh", "./scripts/install.sh", "--with-studio"],
            cwd=fake_repo,
            env=env_fail,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(p_fail.returncode, 0, msg=p_fail.stdout + p_fail.stderr)
        self.assertIn("TRAJECTDB_STUDIO_SHARE_DIR", p_fail.stderr)
        self.assertIn("existing-intact", existing.read_text(encoding="utf-8"))

        # Unset HOME with explicit TRAJECTDB_STUDIO_SHARE_DIR must succeed and forward share dir
        custom_share = self.tmpdir / "co_share"
        env_ok = dict(env_fail)
        env_ok["TRAJECTDB_STUDIO_SHARE_DIR"] = str(custom_share)
        p_ok = subprocess.run(
            ["sh", "./scripts/install.sh", "--with-studio"],
            cwd=fake_repo,
            env=env_ok,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_ok.returncode, 0, msg=p_ok.stdout + p_ok.stderr)
        self.assertIn("1.13.2-new", existing.read_text(encoding="utf-8"))
        self.assertTrue((custom_share / "server.py").is_file())
        self.assertTrue((custom_share / "index.html").is_file())
        self.assertTrue((install_dir / "trajectdb-studio").is_file())

    def test_install_refuses_when_target_binary_path_is_directory(self) -> None:
        ver = self._make_release("v1.13.2", "#!/bin/sh\necho 'trajectdb 1.13.2'\n", include_studio=False)
        for shell in ("sh", "bash"):
            install_dir = self.tmpdir / f"dir_target_{shell}"
            target_dir = install_dir / "trajectdb"
            target_dir.mkdir(parents=True)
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
            self.assertNotEqual(proc.returncode, 0, msg=f"{shell}: {proc.stdout}\n{proc.stderr}")
            self.assertIn("is a directory", proc.stderr)
            self.assertEqual(list(target_dir.iterdir()), [], msg=f"{shell} wrote inside target directory")

    def test_interrupted_install_cleans_up_staged_file_under_dash_and_bash(self) -> None:
        ver = self._make_release(
            "v1.13.2",
            "#!/bin/sh\nsleep 15\necho 'trajectdb 1.13.2'\n",
            include_studio=False,
        )
        shells = ["sh", "bash"]
        if shutil.which("dash"):
            shells.insert(0, "dash")
        for shell in shells:
            install_dir = self.tmpdir / f"sig_{shell}"
            install_dir.mkdir()
            env = os.environ.copy()
            env.pop("TRAJECTDB_BUILD_LOCAL", None)
            env["TRAJECTDB_VERSION"] = ver
            env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
            env["INSTALL_DIR"] = str(install_dir)
            proc = subprocess.Popen(
                [shell, str(INSTALL_SH)],
                cwd=self.work_dir,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                staged_seen = False
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        break
                    if any(p.name.startswith(".trajectdb.tmp.") for p in install_dir.iterdir()):
                        staged_seen = True
                        break
                    time.sleep(0.02)
                self.assertTrue(staged_seen, msg=f"{shell} never created staged file in {install_dir}")
                # A signal that arrives while the shell starts a command can be lost in the new
                # process. The script then waits for that command, so send the signal again.
                deadline = time.monotonic() + 5.0
                while proc.poll() is None and time.monotonic() < deadline:
                    os.killpg(proc.pid, signal.SIGTERM)
                    try:
                        proc.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        pass
                self.assertIsNotNone(proc.poll(), msg=f"{shell} did not stop after SIGTERM")
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
            self.assertNotEqual(proc.returncode, 0)
            leftovers = [p.name for p in install_dir.iterdir() if p.name.startswith(".trajectdb.tmp.")]
            self.assertEqual(leftovers, [], msg=f"{shell} left staged file after SIGTERM: {leftovers}")
            self.assertFalse((install_dir / "trajectdb").exists())

    def test_build_local_passes_target_dir_for_relative_and_absolute_cargo_target_dir(self) -> None:
        fake_repo = self.tmpdir / "fake_repo_tdir"
        (fake_repo / "scripts").mkdir(parents=True)
        (fake_repo / "Cargo.toml").write_text('[package]\nname = "trajectdb"\nversion = "0.0.0"\n', encoding="utf-8")
        shutil.copy2(INSTALL_SH, fake_repo / "scripts" / "install.sh")
        # Stale binary in default target/ must NEVER be installed when CARGO_TARGET_DIR is set
        stale_dir = fake_repo / "target" / "release"
        stale_dir.mkdir(parents=True)
        stale_bin = stale_dir / "trajectdb"
        stale_bin.write_text("#!/bin/sh\necho STALE_OLD_BINARY\n", encoding="utf-8")
        stale_bin.chmod(0o755)

        stub_bin = self.tmpdir / "cargo_tdir_stubs"
        stub_bin.mkdir()
        cargo_stub = stub_bin / "cargo"
        cargo_stub.write_text(
            "#!/bin/sh\n"
            "tdir=''\n"
            'while [ "$#" -gt 0 ]; do\n'
            '  if [ "$1" = "--target-dir" ]; then shift; tdir="$1"; fi\n'
            "  shift\n"
            "done\n"
            'if [ -z "$tdir" ]; then echo "ERROR: --target-dir missing" >&2; exit 77; fi\n'
            'mkdir -p "$tdir/release"\n'
            'printf \'#!/bin/sh\\necho "BUILT_IN:%s"\\n\' "$tdir" > "$tdir/release/trajectdb"\n'
            'chmod +x "$tdir/release/trajectdb"\n',
            encoding="utf-8",
        )
        cargo_stub.chmod(0o755)

        abs_target = self.tmpdir / "abs_cargo_target"
        cases = [
            ("relative", "custom_rel_target", str((fake_repo / "custom_rel_target").resolve())),
            ("absolute", str(abs_target), str(abs_target.resolve())),
        ]
        for label, cargo_env_val, expected_dir in cases:
            for shell in ("sh", "bash"):
                install_dir = self.tmpdir / f"tdir_bin_{label}_{shell}"
                env = os.environ.copy()
                env["TRAJECTDB_BUILD_LOCAL"] = "1"
                env["CARGO_TARGET_DIR"] = cargo_env_val
                env["INSTALL_DIR"] = str(install_dir)
                env["PATH"] = f"{stub_bin}:{env.get('PATH', '')}"
                proc = subprocess.run(
                    [shell, "./scripts/install.sh"],
                    cwd=fake_repo,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, msg=f"{label}/{shell}: {proc.stdout}\n{proc.stderr}")
                self.assertIn(f"BUILT_IN:{expected_dir}", proc.stdout)
                self.assertNotIn("STALE_OLD_BINARY", proc.stdout)
                installed_out = subprocess.check_output([str(install_dir / "trajectdb"), "--version"], text=True)
                self.assertIn(f"BUILT_IN:{expected_dir}", installed_out)

    def test_studio_installer_rejects_unknown_options(self) -> None:
        share_dir = self.tmpdir / "unk_studio_share"
        bin_dir = self.tmpdir / "unk_studio_bin"
        env = os.environ.copy()
        env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(share_dir)
        env["TRAJECTDB_STUDIO_BIN_DIR"] = str(bin_dir)
        for flag in ("--uninstal", "--bogus-flag"):
            proc = subprocess.run(
                ["bash", str(STUDIO_INSTALL_SH), flag],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"{flag} unexpectedly succeeded")
            self.assertIn("Unknown option", proc.stderr)
            self.assertFalse((share_dir / "server.py").exists())
            self.assertFalse((bin_dir / "trajectdb-studio").exists())


class _HealthOkHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self) -> None:
        body = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class StudioServerProfilesTests(unittest.TestCase):
    def _start_target_stub(self) -> tuple[socketserver.TCPServer, str]:
        httpd = socketserver.TCPServer(("127.0.0.1", 0), _HealthOkHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        return httpd, f"http://127.0.0.1:{port}"

    def _start_studio(
        self, home: pathlib.Path, secret: str, target: str = "http://127.0.0.1:4318"
    ) -> tuple[subprocess.Popen, str]:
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
                target,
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

    def _req(
        self,
        base: str,
        method: str,
        path: str,
        secret: str,
        payload: dict | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        headers = {"X-Studio-Secret": secret}
        if extra_headers:
            headers.update(extra_headers)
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

    def test_corrupt_connections_json_returns_500_and_allows_default_target_only(self) -> None:
        secret = "test-corrupt-secret"
        target_httpd, target_url = self._start_target_stub()
        try:
            with tempfile.TemporaryDirectory(prefix="tdb_studio_corrupt_") as td:
                home = pathlib.Path(td)
                conn = home / "connections.json"
                corrupt_raw = '[{"id": "prod", "url": "http://127.0.0.1:4318", "token": "KEEP_ME",},]\n'
                conn.write_text(corrupt_raw, encoding="utf-8")
                proc, base = self._start_studio(home, secret, target=target_url)
                try:
                    st_get, body_get = self._req(base, "GET", "/studio-api/profiles", secret)
                    self.assertEqual(st_get, 500)
                    self.assertIn("Invalid JSON", body_get["error"])

                    st_post, body_post = self._req(
                        base,
                        "POST",
                        "/studio-api/profiles",
                        secret,
                        {"profiles": [{"id": "new", "name": "New", "url": target_url}]},
                    )
                    self.assertEqual(st_post, 500)
                    self.assertIn("Invalid JSON", body_post["error"])

                    # Queries and pings to --target still succeed
                    st_ping_ok, body_ping_ok = self._req(base, "POST", "/studio-api/ping", secret, {"url": target_url})
                    self.assertEqual(st_ping_ok, 200, msg=body_ping_ok)
                    self.assertTrue(body_ping_ok["ok"], msg=body_ping_ok)

                    st_proxy_ok, body_proxy_ok = self._req(base, "GET", "/proxy/health", secret)
                    self.assertEqual(st_proxy_ok, 200, msg=body_proxy_ok)
                    self.assertTrue(body_proxy_ok["ok"], msg=body_proxy_ok)

                    # Other targets stay refused
                    st_ping_other, _ = self._req(
                        base, "POST", "/studio-api/ping", secret, {"url": "http://127.0.0.1:4399"}
                    )
                    self.assertEqual(st_ping_other, 500)
                    st_proxy_other, _ = self._req(
                        base,
                        "GET",
                        "/proxy/health",
                        secret,
                        extra_headers={"X-TrajectDB-Target": "http://127.0.0.1:4399"},
                    )
                    self.assertEqual(st_proxy_other, 500)

                    # Original file is untouched
                    self.assertEqual(conn.read_text(encoding="utf-8"), corrupt_raw)
                finally:
                    self._stop_studio(proc)
        finally:
            target_httpd.shutdown()
            target_httpd.server_close()

    def test_zero_byte_connections_json_acts_like_empty_array(self) -> None:
        secret = "test-zero-byte-secret"
        with tempfile.TemporaryDirectory(prefix="tdb_studio_zero_") as td:
            home = pathlib.Path(td)
            conn = home / "connections.json"
            conn.write_bytes(b"")
            proc, base = self._start_studio(home, secret)
            try:
                st_get, body_get = self._req(base, "GET", "/studio-api/profiles", secret)
                self.assertEqual(st_get, 200, msg=body_get)
                self.assertEqual(len(body_get["profiles"]), 1)
                self.assertEqual(body_get["profiles"][0]["id"], "local-default")
                self.assertTrue(isinstance(body_get["revision"], str) and body_get["revision"])

                profs = list(body_get["profiles"]) + [
                    {
                        "id": "srv-after-zero",
                        "name": "After Zero",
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

    def test_profiles_revision_uses_per_process_hmac_key(self) -> None:
        secret = "test-hmac-secret"
        profiles = [
            {
                "id": "srv-sec",
                "name": "Secret Server",
                "url": "http://127.0.0.1:4318",
                "database": "default",
                "authType": "apikey",
                "token": "SUPER_SECRET_TOKEN",
                "color": "#38bdf8",
            }
        ]
        plain_sha = hashlib.sha256(
            json.dumps(profiles, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:32]
        with tempfile.TemporaryDirectory(prefix="tdb_studio_hmac_") as td:
            home = pathlib.Path(td)
            (home / "connections.json").write_text(json.dumps(profiles), encoding="utf-8")
            proc1, base1 = self._start_studio(home, secret)
            try:
                st1, body1 = self._req(base1, "GET", "/studio-api/profiles", secret)
                self.assertEqual(st1, 200, msg=body1)
                rev1 = body1["revision"]
            finally:
                self._stop_studio(proc1)

            proc2, base2 = self._start_studio(home, secret)
            try:
                st2, body2 = self._req(base2, "GET", "/studio-api/profiles", secret)
                self.assertEqual(st2, 200, msg=body2)
                rev2 = body2["revision"]
            finally:
                self._stop_studio(proc2)

            self.assertRegex(rev1, r"^[0-9a-f]{32}$")
            self.assertRegex(rev2, r"^[0-9a-f]{32}$")
            self.assertNotEqual(rev1, plain_sha)
            self.assertNotEqual(rev2, plain_sha)
            self.assertNotEqual(rev1, rev2)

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
        target_httpd, target_url = self._start_target_stub()
        try:
            with tempfile.TemporaryDirectory(prefix="tdb_studio_nonutf8_") as td:
                home = pathlib.Path(td)
                conn = home / "connections.json"
                raw_bytes = b"\xff\xfe[invalid-latin1-\xe9]\n"
                conn.write_bytes(raw_bytes)
                proc, base = self._start_studio(home, secret, target=target_url)
                try:
                    st_get, body_get = self._req(base, "GET", "/studio-api/profiles", secret)
                    self.assertEqual(st_get, 500, msg=body_get)
                    self.assertIn("Unable to read Studio profiles file", body_get["error"])

                    st_post, body_post = self._req(
                        base,
                        "POST",
                        "/studio-api/profiles",
                        secret,
                        {"profiles": [{"id": "new", "name": "New", "url": target_url}]},
                    )
                    self.assertEqual(st_post, 500, msg=body_post)

                    # Requests to --target proceed even when connections.json cannot be decoded
                    st_ping_ok, body_ping_ok = self._req(
                        base, "POST", "/studio-api/ping", secret, {"url": target_url}
                    )
                    self.assertEqual(st_ping_ok, 200, msg=body_ping_ok)
                    self.assertTrue(body_ping_ok["ok"], msg=body_ping_ok)

                    st_proxy_ok, body_proxy_ok = self._req(base, "GET", "/proxy/health", secret)
                    self.assertEqual(st_proxy_ok, 200, msg=body_proxy_ok)
                    self.assertTrue(body_proxy_ok["ok"], msg=body_proxy_ok)

                    # Requests to any other target stay refused
                    st_ping_other, body_ping_other = self._req(
                        base, "POST", "/studio-api/ping", secret, {"url": "http://127.0.0.1:4399"}
                    )
                    self.assertEqual(st_ping_other, 500, msg=body_ping_other)

                    st_proxy_other, body_proxy_other = self._req(
                        base,
                        "GET",
                        "/proxy/health",
                        secret,
                        extra_headers={"X-TrajectDB-Target": "http://127.0.0.1:4399"},
                    )
                    self.assertEqual(st_proxy_other, 500, msg=body_proxy_other)

                    # Non-UTF-8 file bytes are never overwritten
                    self.assertEqual(conn.read_bytes(), raw_bytes)
                finally:
                    self._stop_studio(proc)
        finally:
            target_httpd.shutdown()
            target_httpd.server_close()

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
        self.assertNotIn("groupBySig", batches_fn)
        import_fn = _extract_studio_fn(html, "runImportRows")
        self.assertIn("buildImportBatches(rows, chunkSz)", import_fn)
        save_fn = _extract_studio_fn(html, "saveServerProfile")
        self.assertLess(save_fn.index("await saveProfilesToServer("), save_fn.index("state.activeId = obj.id;"))
        del_fn = _extract_studio_fn(html, "deleteServerProfile")
        self.assertLess(del_fn.index("await saveProfilesToServer("), del_fn.index("state.activeId = state.profiles[0]?.id"))

    def test_csv_validation_ordered_import_409_catalog_and_late_query_reply(self) -> None:
        node = shutil.which("node")
        if node is None:
            env_node = os.environ.get("NODE_BIN")
            if env_node:
                node = shutil.which(env_node) or (env_node if pathlib.Path(env_node).is_file() else None)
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
                "runImportRows",
                "saveProfilesToServer",
                "saveServerProfile",
                "deleteServerProfile",
                "connectActiveServer",
                "refreshCatalog",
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

// 3. NDJSON & JSON array preserve exact row order: only batch consecutive rows with same key set
const ndRows = parseImportRows(
  '{"id":1}\n' +
  '{"id":2,"retries":5}\n' +
  '{"note":"hi","id":3}\n' +
  '{"id":4}\n' +
  '{"id":5,"note":"bye"}\n' +
  '{"note":null,"id":6}\n'
);
const batches = buildImportBatches(ndRows, 250);
assert.equal(batches.length, 5);
const typeByCol = new Map([['id', 'Int64'], ['retries', 'Int32'], ['note', 'Nullable(String)']]);
const sqls = batches.map((b) => {
  const vals = b.rows.map((r) => '(' + b.cols.map((c) => sqlLitForType(r[c], typeByCol.get(c) || '')).join(', ') + ')').join(', ');
  return `INSERT INTO t (${b.cols.join(', ')}) VALUES ${vals};`;
});
assert.deepEqual(sqls, [
  'INSERT INTO t (id) VALUES (1);',
  'INSERT INTO t (id, retries) VALUES (2, 5);',
  "INSERT INTO t (note, id) VALUES ('hi', 3);",
  'INSERT INTO t (id) VALUES (4);',
  "INSERT INTO t (id, note) VALUES (5, 'bye'), (6, NULL);",
]);

// 3b. ReplacingMergeTree a, b, c order preservation: a and c MUST NOT be reordered ahead of b
const abcText = '{"id":7,"val":"a"}\n{"id":7,"val":"b","extra":1}\n{"id":7,"val":"c"}\n';
const abcBatches = buildImportBatches(parseImportRows(abcText), 250);
assert.equal(abcBatches.length, 3);
assert.deepEqual(abcBatches.map((b) => b.rows.map((r) => r.val)), [['a'], ['b'], ['c']]);

// 3c. Chunk-size split preserves order
const fiveRows = Array.from({ length: 5 }, (_, i) => ({ id: i + 1 }));
const splitBatches = buildImportBatches(fiveRows, 2);
assert.deepEqual(splitBatches.map((b) => b.rows.map((r) => r.id)), [[1, 2], [3, 4], [5]]);
assert.throws(() => buildImportBatches([{}]), /no columns/);

// 4. Harness state & mocks for async UI functions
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
let populateImportCount = 0;
const historyLog = [];
const persistLocal = () => {};
const renderServerSelect = () => {};
const renderSrvList = () => {};
const realConnectActiveServer = connectActiveServer;
let useRealConnectActiveServer = false;
connectActiveServer = async () => {
  connectCount++;
  if (useRealConnectActiveServer) return realConnectActiveServer();
};
const renderTree = () => { renderTreeCount++; };
const populateImportTables = () => { populateImportCount++; };
const pushHistoryEntry = (entry) => { historyLog.push(entry); };
let ensureColsImpl = async () => [
  { name: 'id', type: 'Int64' },
  { name: 'val', type: 'String' },
  { name: 'extra', type: 'Int32' },
];
const ensureColumns = async (tbl) => ensureColsImpl(tbl);

// Keep real refreshCatalog saved under realRefreshCatalog; executeCurrentSql/runImportRows call refreshCatalog()
const realRefreshCatalog = refreshCatalog;
let useRealRefreshCatalog = false;
refreshCatalog = async () => {
  catalogRefreshCount++;
  if (useRealRefreshCatalog) return realRefreshCatalog();
};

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
  databases: ['default', 'analytics'],
  activeDb: 'analytics',
  tables: [],
  columnsByTable: {},
  activeTabId: 't1',
  querySeq: 0,
  connectSeq: 0,
  catalogSeq: 0,
  lastResult: null,
  resView: 'grid',
  sortCol: -1,
  sortAsc: true,
};
const activeProfile = () => state.profiles.find((p) => p.id === state.activeId) || state.profiles[0];

let mockFetchImpl = null;
globalThis.fetch = async (...args) => mockFetchImpl(...args);

async function runAsyncChecks() {
  // 3d. Direct runImportRows execution: a, b, c order + mid-import failure + mid-import switch
  const sentImportSql = [];
  globalThis.runQueryRaw = async (sql, db, prof) => {
    sentImportSql.push({ sql, db, profId: prof.id });
    return { columns: [], rows: [] };
  };
  catalogRefreshCount = 0;
  const impOk = await runImportRows('items', abcText, 250);
  assert.equal(impOk.ok, true);
  assert.equal(impOk.done, 3);
  assert.equal(sentImportSql.length, 3);
  assert.match(sentImportSql[0].sql, /INSERT INTO items \(id, val\) VALUES\n\(7, 'a'\);/);
  assert.match(sentImportSql[1].sql, /INSERT INTO items \(id, val, extra\) VALUES\n\(7, 'b', 1\);/);
  assert.match(sentImportSql[2].sql, /INSERT INTO items \(id, val\) VALUES\n\(7, 'c'\);/);
  assert.match($('imp-status').textContent, /Successfully imported 3 rows/);
  assert.equal(catalogRefreshCount, 1);

  // Mid-import failure on batch 2: writes only row 1 ('a'), never sends row 3 ('c')
  const failSent = [];
  toasts.length = 0;
  globalThis.runQueryRaw = async (sql) => {
    failSent.push(sql);
    if (failSent.length === 2) throw new Error('disk full');
    return { columns: [], rows: [] };
  };
  const impFail = await runImportRows('items', abcText, 250);
  assert.equal(impFail.ok, false);
  assert.equal(impFail.done, 1);
  assert.equal(failSent.length, 2);
  assert.match(failSent[0], /'a'/);
  assert.match(failSent[1], /'b'/);
  assert.match($('imp-status').textContent, /disk full\. Wrote 1 \/ 3 rows/);
  assert.ok(toasts.some((t) => t.k === 'err' && /disk full/.test(t.m) && /Wrote 1 \/ 3/.test(t.m)));

  // Mid-import destination change after batch 1: stops before batch 2
  const stopSent = [];
  toasts.length = 0;
  globalThis.runQueryRaw = async (sql) => {
    stopSent.push(sql);
    state.activeDb = 'other_db';
    return { columns: [], rows: [] };
  };
  const impStop = await runImportRows('items', abcText, 250);
  assert.equal(impStop.ok, false);
  assert.equal(impStop.stopped, true);
  assert.equal(impStop.done, 1);
  assert.equal(stopSent.length, 1);
  assert.match($('imp-status').textContent, /destination changed mid-import\. Wrote 1 \/ 3 rows/);
  state.activeDb = 'analytics';

  // 4a. Adding srv-d hits 409 with [srv-a, srv-b, srv-c]: activeId MUST stay srv-b and NOT reconnect
  connectCount = 0;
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

  // 4b. Deleting active srv-b hits 409 where srv-b still exists unchanged: activeId MUST stay srv-b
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

  // 4c. 409 where another tab changed active srv-b URL: reconnects and names Server B
  toasts.length = 0;
  mockFetchImpl = async () => ({
    ok: false,
    status: 409,
    json: async () => ({
      error: 'conflict',
      revision: 'rev-4',
      profiles: [
        { id: 'srv-a', name: 'Server A', url: 'http://127.0.0.1:4318', database: 'default', authType: 'none' },
        { id: 'srv-b', name: 'Server B', url: 'http://127.0.0.1:4399', database: 'analytics', authType: 'none' },
      ],
    }),
  });
  await saveServerProfile({ id: 'srv-b', name: 'Server B', url: 'http://127.0.0.1:4399', database: 'analytics', authType: 'none', token: '' });
  assert.equal(state.activeId, 'srv-b');
  assert.equal(connectCount, 1);
  assert.match(toasts[toasts.length - 1].m, /Server B/);

  // 4d. 409 where another tab changed active srv-b database: reconnects and names Server B
  toasts.length = 0;
  mockFetchImpl = async () => ({
    ok: false,
    status: 409,
    json: async () => ({
      error: 'conflict',
      revision: 'rev-5',
      profiles: [
        { id: 'srv-a', name: 'Server A', url: 'http://127.0.0.1:4318', database: 'default', authType: 'none' },
        { id: 'srv-b', name: 'Server B', url: 'http://127.0.0.1:4399', database: 'staging', authType: 'none' },
      ],
    }),
  });
  await saveServerProfile({ id: 'srv-x', name: 'Server X', url: 'http://127.0.0.1:4355', database: 'default', authType: 'none', token: '' });
  assert.equal(connectCount, 2);
  assert.match(toasts[toasts.length - 1].m, /Server B/);

  // 4e. 409 where another tab changed active srv-b authType: reconnects and names Server B
  toasts.length = 0;
  mockFetchImpl = async () => ({
    ok: false,
    status: 409,
    json: async () => ({
      error: 'conflict',
      revision: 'rev-6',
      profiles: [
        { id: 'srv-a', name: 'Server A', url: 'http://127.0.0.1:4318', database: 'default', authType: 'none' },
        { id: 'srv-b', name: 'Server B', url: 'http://127.0.0.1:4399', database: 'staging', authType: 'apikey' },
      ],
    }),
  });
  await saveServerProfile({ id: 'srv-y', name: 'Server Y', url: 'http://127.0.0.1:4356', database: 'default', authType: 'none', token: '' });
  assert.equal(connectCount, 3);
  assert.match(toasts[toasts.length - 1].m, /Server B/);

  // 4f. 409 where another tab deleted srv-b: falls back to srv-a, reconnects, and names Server A
  toasts.length = 0;
  mockFetchImpl = async () => ({
    ok: false,
    status: 409,
    json: async () => ({
      error: 'conflict',
      revision: 'rev-7',
      profiles: [
        { id: 'srv-a', name: 'Server A', url: 'http://127.0.0.1:4318', database: 'default', authType: 'none' },
        { id: 'srv-c', name: 'Server C', url: 'http://127.0.0.1:4320', database: 'default', authType: 'none' },
      ],
    }),
  });
  const okAdd2 = await saveServerProfile({ id: 'srv-e', name: 'Server E', url: 'http://127.0.0.1:4322', database: 'default', authType: 'none', token: '' });
  assert.equal(okAdd2, false);
  assert.equal(state.activeId, 'srv-a');
  assert.equal(connectCount, 4);
  assert.match(toasts[toasts.length - 1].m, /Server A/);

  // 5. Query reply after tab/db/server change (no newer query) is NOT dropped and clears "Running…"
  let nextSql = 'SELECT 1';
  globalThis.getSelectedOrFullSql = () => nextSql;
  let resolveQ1, resolveQ2, rejectQ1;
  let qCall = 0;
  globalThis.runQueryRaw = (sql, db, prof) => new Promise((resolve, reject) => {
    qCall++;
    if (qCall === 1) { resolveQ1 = resolve; rejectQ1 = reject; }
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

  // 5b. Late SELECT reply IS dropped when a newer query replaced it
  qCall = 0;
  state.activeId = 'srv-a';
  state.activeDb = 'analytics';
  nextSql = 'SELECT slow';
  const pSlow = executeCurrentSql(false);
  state.activeId = 'srv-b';
  state.activeDb = 'prod';
  nextSql = 'SELECT fast';
  const pFast = executeCurrentSql(false);
  resolveQ2({ columns: ['who'], rows: [['from-B']], elapsed_ms: 0.9 });
  await pFast;
  resolveQ1({ columns: ['who'], rows: [['stale-from-A']], elapsed_ms: 5.0 });
  await pSlow;
  assert.equal(state.lastResult.serverName, 'Server B');
  assert.deepEqual(state.lastResult.rows, [['from-B']]);

  // 5c. Superseded WRITE on same server leaves result pane alone, records history, refreshes catalog
  qCall = 0;
  historyLog.length = 0;
  catalogRefreshCount = 0;
  state.activeId = 'srv-a';
  state.activeDb = 'analytics';
  nextSql = 'INSERT INTO events VALUES (1)';
  const pWriteOk = executeCurrentSql(false);
  nextSql = 'SELECT 99';
  const pNewerSel = executeCurrentSql(false);
  resolveQ2({ columns: ['n'], rows: [[99]], elapsed_ms: 0.5 });
  await pNewerSel;
  resolveQ1({ columns: [], rows: [], elapsed_ms: 12.0 });
  await pWriteOk;
  assert.deepEqual(state.lastResult.rows, [[99]]);
  assert.ok(historyLog.some((h) => h.sql === 'INSERT INTO events VALUES (1)'));
  assert.equal(catalogRefreshCount, 1);

  // 5d. Superseded WRITE on a DIFFERENT server still records history, does NOT refresh catalog
  qCall = 0;
  historyLog.length = 0;
  catalogRefreshCount = 0;
  state.activeId = 'srv-a';
  state.activeDb = 'analytics';
  nextSql = 'INSERT INTO events VALUES (2)';
  const pWriteOther = executeCurrentSql(false);
  state.activeId = 'srv-b';
  state.activeDb = 'prod';
  nextSql = 'SELECT 100';
  const pSelB = executeCurrentSql(false);
  resolveQ2({ columns: ['n'], rows: [[100]], elapsed_ms: 0.4 });
  await pSelB;
  resolveQ1({ columns: [], rows: [], elapsed_ms: 9.0 });
  await pWriteOther;
  assert.deepEqual(state.lastResult.rows, [[100]]);
  assert.ok(historyLog.some((h) => h.sql === 'INSERT INTO events VALUES (2)'));
  assert.equal(catalogRefreshCount, 0);

  // 5e. Superseded WRITE error (including leading comment) leaves result pane alone, logs history, shows toast
  qCall = 0;
  historyLog.length = 0;
  toasts.length = 0;
  state.activeId = 'srv-a';
  state.activeDb = 'analytics';
  nextSql = '-- cleanup\nDELETE FROM events WHERE id = 2';
  const pWriteErr = executeCurrentSql(false);
  nextSql = 'SELECT 101';
  const pSelKeep = executeCurrentSql(false);
  resolveQ2({ columns: ['n'], rows: [[101]], elapsed_ms: 0.3 });
  await pSelKeep;
  rejectQ1(new Error('permission denied'));
  await pWriteErr;
  assert.deepEqual(state.lastResult.rows, [[101]]);
  assert.ok(historyLog.some((h) => h.sql.includes('DELETE FROM events')));
  assert.ok(toasts.some((t) => t.k === 'err' && /Server A/.test(t.m) && /permission denied/.test(t.m)));

  // 5e2. Leading -- comments with blank lines, indentation, or multiple comments still classify writes
  for (const [label, writeSql, shouldReject] of [
    ['blank line after --', '-- cleanup\n\nDELETE FROM t', true],
    ['indented write after --', '-- load\n  INSERT INTO t VALUES (1)', false],
    ['multiple indented -- comments', '-- a\n  -- b\nCREATE TABLE t (id INT)', false],
  ]) {
    qCall = 0;
    historyLog.length = 0;
    toasts.length = 0;
    catalogRefreshCount = 0;
    state.activeId = 'srv-a';
    state.activeDb = 'analytics';
    nextSql = writeSql;
    const pW = executeCurrentSql(false);
    nextSql = 'SELECT 202';
    const pS = executeCurrentSql(false);
    resolveQ2({ columns: ['n'], rows: [[202]], elapsed_ms: 0.2 });
    await pS;
    if (shouldReject) {
      rejectQ1(new Error('write denied: ' + label));
    } else {
      resolveQ1({ columns: [], rows: [], elapsed_ms: 4.0 });
    }
    await pW;
    assert.deepEqual(state.lastResult.rows, [[202]], label);
    assert.ok(historyLog.some((h) => h.sql === writeSql), 'missing history for ' + label);
    if (shouldReject) {
      assert.ok(
        toasts.some((t) => t.k === 'err' && /Server A/.test(t.m) && t.m.includes(label)),
        'missing error toast for ' + label
      );
    } else {
      assert.equal(catalogRefreshCount, 1, 'expected catalog refresh for ' + label);
    }
  }

  // Superseded commented SELECT remains classified as non-write (no history entry or catalog refresh)
  qCall = 0;
  historyLog.length = 0;
  catalogRefreshCount = 0;
  state.activeId = 'srv-a';
  state.activeDb = 'analytics';
  nextSql = '-- read\n\n  SELECT 1';
  const pCommentedSel = executeCurrentSql(false);
  nextSql = 'SELECT 203';
  const pSelNewer = executeCurrentSql(false);
  resolveQ2({ columns: ['n'], rows: [[203]], elapsed_ms: 0.2 });
  await pSelNewer;
  resolveQ1({ columns: ['n'], rows: [[1]], elapsed_ms: 1.0 });
  await pCommentedSel;
  assert.equal(historyLog.some((h) => h.sql === '-- read\n\n  SELECT 1'), false);
  assert.equal(catalogRefreshCount, 0);

  // 5f. Query error after tab/db/server change (no newer query) clears "Running…" and labels server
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

  // 6. refreshCatalog: failed database list preserves state.databases and state.activeDb
  state.activeId = 'srv-a';
  state.databases = ['default', 'analytics'];
  state.activeDb = 'analytics';
  state.columnsByTable = {};
  const colProfsSeen = [];
  globalThis.runQueryRaw = async (sql, db, prof) => {
    if (sql.includes('system.databases')) throw new Error('temporary network blip');
    if (sql.includes('system.tables')) return { columns: ['name'], rows: [['events']] };
    if (sql.includes('system.columns')) {
      colProfsSeen.push(prof);
      return { columns: ['table', 'name', 'type'], rows: [['events', 'id', 'Int64']] };
    }
    throw new Error('unexpected query: ' + sql);
  };
  await realRefreshCatalog();
  assert.deepEqual(state.databases, ['default', 'analytics']);
  assert.equal(state.activeDb, 'analytics');
  assert.equal(colProfsSeen.length, 1);
  assert.equal(colProfsSeen[0].id, 'srv-a');
  assert.deepEqual(state.columnsByTable.events, [{ name: 'id', type: 'Int64' }]);

  // 6b. Successful database list that no longer contains activeDb switches activeDb
  globalThis.runQueryRaw = async (sql) => {
    if (sql.includes('system.databases')) return { columns: ['name'], rows: [['default'], ['prod']] };
    if (sql.includes('system.tables')) return { columns: ['name'], rows: [['events']] };
    if (sql.includes('system.columns')) return { columns: ['table', 'name', 'type'], rows: [] };
    throw new Error('unexpected query: ' + sql);
  };
  await realRefreshCatalog();
  assert.deepEqual(state.databases, ['default', 'prod']);
  assert.equal(state.activeDb, 'default');

  // 6c. A key without admin rights sees the active database only when the call names it
  const databaseCalls = [];
  const fakeServer = (listDatabases) => async (sql, db) => {
    if (sql.includes('system.databases')) {
      databaseCalls.push(db);
      return { columns: ['name'], rows: (await listDatabases(db)).map((name) => [name]) };
    }
    if (sql.includes('system.tables')) return { columns: ['name'], rows: [['events']] };
    if (sql.includes('system.columns')) return { columns: ['table', 'name', 'type'], rows: [] };
    throw new Error('unexpected query: ' + sql);
  };
  const startWith = (activeDb) => {
    state.databases = ['default', 'analytics', 'prod'];
    state.activeDb = activeDb;
    databaseCalls.length = 0;
    toasts.length = 0;
  };
  startWith('analytics');
  globalThis.runQueryRaw = fakeServer((db) => (db === 'analytics' ? ['analytics', 'default', 'system'] : ['default', 'system']));
  await realRefreshCatalog();
  assert.equal(state.activeDb, 'analytics');
  assert.deepEqual(state.databases, ['analytics', 'default', 'system']);
  assert.match($('db-select').innerHTML, /value="analytics" selected/);
  assert.deepEqual(databaseCalls, ['analytics']);
  assert.deepEqual(toasts, []);

  // 6d. A dropped database: ask once more without it, switch, and say so once
  startWith('analytics');
  globalThis.runQueryRaw = fakeServer((db) => {
    if (db === 'analytics') throw new Error("HTTP 502: shard 2 answered: DATABASE 'Analytics' does not exist");
    return ['default', 'prod', 'system'];
  });
  await realRefreshCatalog();
  assert.equal(state.activeDb, 'default');
  assert.deepEqual(state.databases, ['default', 'prod', 'system']);
  assert.match($('db-select').innerHTML, /value="default" selected/);
  assert.deepEqual(databaseCalls, ['analytics', 'default']);
  assert.equal(toasts.length, 1);
  assert.match(toasts[0].m, /analytics/);
  assert.match(toasts[0].m, /default/);

  // 6d-1. A name that the server never accepts, as a saved profile can hold it
  startWith('my db');
  globalThis.runQueryRaw = fakeServer((db) => {
    if (db !== 'default') throw new Error("HTTP 400: Invalid database name 'my db' (allowed: letters)");
    return ['default', 'system'];
  });
  await realRefreshCatalog();
  assert.equal(state.activeDb, 'default');
  assert.deepEqual(databaseCalls, ['my db', 'default']);
  assert.equal(toasts.length, 1);

  // 6d-2. When the second call fails too, or another database is missing, nothing changes
  for (const message of ["Database 'analytics' does not exist", "Database 'prod' does not exist", 'HTTP 404']) {
    startWith('analytics');
    globalThis.runQueryRaw = fakeServer(() => { throw new Error(message); });
    await realRefreshCatalog();
    assert.equal(state.activeDb, 'analytics', message);
    assert.deepEqual(state.databases, ['default', 'analytics', 'prod'], message);
    assert.equal(databaseCalls.length, message.includes("'analytics'") ? 2 : 1, message);
    assert.deepEqual(toasts, [], message);
  }

  // 6e. A list that arrives late does not undo the choice of another database
  for (const listed of [['default', 'prod'], ['default']]) {
    startWith('analytics');
    let sendList;
    globalThis.runQueryRaw = fakeServer(() => new Promise((resolve) => { sendList = resolve; }));
    const pLate = realRefreshCatalog();
    for (let i = 0; i < 10 && !sendList; i++) await Promise.resolve();
    assert.ok(sendList, 'expected system.databases to be in-flight');
    state.activeDb = 'prod';
    sendList(listed);
    await pLate;
    assert.equal(state.activeDb, 'prod');
    assert.match($('db-select').innerHTML, /value="prod" selected/);
    assert.deepEqual(toasts, []);
  }

  // 6f. Capitals: take the spelling of the server without a message. An empty list changes nothing
  startWith('Analytics');
  globalThis.runQueryRaw = fakeServer(() => ['analytics', 'default']);
  await realRefreshCatalog();
  assert.equal(state.activeDb, 'analytics');
  assert.deepEqual(toasts, []);
  startWith('analytics');
  globalThis.runQueryRaw = fakeServer(() => []);
  await realRefreshCatalog();
  assert.equal(state.activeDb, 'analytics');
  assert.deepEqual(state.databases, ['default', 'analytics', 'prod']);
  assert.deepEqual(toasts, []);

  // 7. Stale columns query from Server A must NOT mix columns into Server B (success & inner/outer catches)
  let resolveColsA, rejectColsA;
  state.activeId = 'srv-a';
  state.databases = ['default'];
  state.activeDb = 'default';
  state.columnsByTable = { b_tbl: [{ name: 'b_col', type: 'String' }] };
  renderTreeCount = 0;
  globalThis.runQueryRaw = (sql) => {
    if (sql.includes('system.databases')) return Promise.resolve({ columns: ['name'], rows: [['default']] });
    if (sql.includes('system.tables')) return Promise.resolve({ columns: ['name'], rows: [['a_tbl']] });
    if (sql.includes('system.columns')) return new Promise((res, rej) => { resolveColsA = res; rejectColsA = rej; });
    return Promise.reject(new Error('unexpected'));
  };
  const pCatA = realRefreshCatalog();
  // Wait for databases & tables microtasks to reach system.columns
  for (let i = 0; i < 10 && !resolveColsA; i++) await Promise.resolve();
  assert.ok(resolveColsA, 'expected system.columns to be in-flight');
  // User switches to Server B before Server A columns return
  state.activeId = 'srv-b';
  state.catalogSeq++;
  state.columnsByTable = { b_tbl: [{ name: 'b_col', type: 'String' }] };
  resolveColsA({ columns: ['table', 'name', 'type'], rows: [['a_tbl', 'a_col', 'Int64']] });
  await pCatA;
  assert.deepEqual(state.columnsByTable, { b_tbl: [{ name: 'b_col', type: 'String' }] });
  assert.equal(renderTreeCount, 0);

  // 7b. Stale columns query error (inner catch) must bail out without overwriting columns or tree
  resolveColsA = null;
  rejectColsA = null;
  state.activeId = 'srv-a';
  renderTreeCount = 0;
  const pCatAErr = realRefreshCatalog();
  for (let i = 0; i < 10 && !rejectColsA; i++) await Promise.resolve();
  state.activeId = 'srv-b';
  state.catalogSeq++;
  state.columnsByTable = { b_tbl: [{ name: 'b_col', type: 'String' }] };
  rejectColsA(new Error('cols failed on A'));
  await pCatAErr;
  assert.deepEqual(state.columnsByTable, { b_tbl: [{ name: 'b_col', type: 'String' }] });
  assert.equal(renderTreeCount, 0);

  // 7c. Stale outer catch (SHOW TABLES rejects after server switch) must NOT overwrite tree-body
  let rejectShowA;
  state.activeId = 'srv-a';
  $('tree-body').innerHTML = '<div>Server B tree</div>';
  globalThis.runQueryRaw = (sql) => {
    if (sql.includes('system.databases')) return Promise.resolve({ columns: ['name'], rows: [['default']] });
    if (sql.includes('system.tables')) return Promise.reject(new Error('no system.tables'));
    if (sql.includes('SHOW TABLES')) return new Promise((_, rej) => { rejectShowA = rej; });
    return Promise.reject(new Error('unexpected'));
  };
  const pCatOuter = realRefreshCatalog();
  for (let i = 0; i < 10 && !rejectShowA; i++) await Promise.resolve();
  state.activeId = 'srv-b';
  state.catalogSeq++;
  rejectShowA(new Error('A disconnected'));
  await pCatOuter;
  assert.equal($('tree-body').innerHTML, '<div>Server B tree</div>');

  // 8. connectActiveServer resets prior server's databases/tables/columns before ping/catalog load
  //    so a failed database list right after switching servers does not show the previous server's list.
  state.activeId = 'srv-a';
  state.databases = ['default', 'alpha_db'];
  state.activeDb = 'alpha_db';
  state.tables = [{ name: 'alpha_tbl', database: 'alpha_db', engine: 'MergeTree', total_rows: 10, total_bytes: 100 }];
  state.columnsByTable = { alpha_tbl: [{ name: 'id', type: 'Int64' }] };
  $('db-select').innerHTML = '<option value="alpha_db" selected>alpha_db</option>';
  renderTreeCount = 0;
  populateImportCount = 0;
  useRealRefreshCatalog = true;
  mockFetchImpl = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ ok: true, latency_ms: 1.5 }),
  });
  globalThis.runQueryRaw = async (sql) => {
    if (sql.includes('system.databases')) throw new Error('SHOW DATABASES failed on B');
    if (sql.includes('system.tables')) return { columns: ['name'], rows: [['beta_tbl']] };
    if (sql.includes('system.columns')) return { columns: ['table', 'name', 'type'], rows: [['beta_tbl', 'k', 'String']] };
    throw new Error('unexpected query: ' + sql);
  };
  state.activeId = 'srv-b';
  await realConnectActiveServer();
  assert.equal(state.activeDb, 'prod');
  assert.deepEqual(state.databases, ['prod']);
  assert.match($('db-select').innerHTML, /prod/);
  assert.doesNotMatch($('db-select').innerHTML, /alpha_db/);
  assert.deepEqual(state.tables.map((t) => t.name), ['beta_tbl']);
  assert.deepEqual(Object.keys(state.columnsByTable), ['beta_tbl']);
  assert.ok(renderTreeCount >= 1);
  assert.ok(populateImportCount >= 1);

  // 8b. Server switch where both database list and table list fail leaves zero tables/columns from prior server
  globalThis.runQueryRaw = async (sql) => {
    if (sql.includes('system.databases')) throw new Error('databases unavailable');
    if (sql.includes('system.tables') || sql.includes('SHOW TABLES')) throw new Error('tables unavailable');
    throw new Error('unexpected query: ' + sql);
  };
  state.activeId = 'srv-a';
  await realConnectActiveServer();
  assert.equal(state.activeDb, 'analytics');
  assert.deepEqual(state.databases, ['analytics']);
  assert.deepEqual(state.tables, []);
  assert.deepEqual(state.columnsByTable, {});
  assert.match($('db-select').innerHTML, /analytics/);
  assert.doesNotMatch($('db-select').innerHTML, /prod/);
  assert.match($('tree-body').innerHTML, /Catalog error: tables unavailable/);
  useRealRefreshCatalog = false;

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
        inst = INSTALL_SH.read_text(encoding="utf-8")
        m = re.search(r'^VERSION="\$\{TRAJECTDB_VERSION:-([^}]+)\}"', inst, re.M)
        self.assertIsNotNone(m, "VERSION default not found in scripts/install.sh")
        version = m.group(1)
        doc = (REPO_ROOT / "docs" / "DEPLOY_ANY_CLOUD.md").read_text(encoding="utf-8")
        self.assertNotIn("/tmp/trajectdb-install.sh", doc)
        self.assertIn("set -euo pipefail", doc)
        self.assertIn('stage="$(mktemp -d)"', doc)
        self.assertIn('less "$stage/install.sh" || cat "$stage/install.sh"', doc)
        self.assertIn(f"/{version}/scripts/install.sh", doc)

    def test_multi_agent_benchmark_doc_discloses_exact_chart_basis(self) -> None:
        doc = (REPO_ROOT / "docs" / "benchmarks" / "methodology.md").read_text(encoding="utf-8")
        self.assertNotIn("unarchived", doc)
        self.assertIn("benchmarks/raw/agy/README.md", doc)
        self.assertIn("single first runs after a restart", doc)
        self.assertIn("result-cache hits", doc)
        self.assertIn("$226", doc)
        self.assertIn("$66", doc)
        self.assertIn("$16", doc)
        self.assertIn("14.3x", doc)
        self.assertIn("warm P50", doc)
        self.assertIn("3,031–3,066 QPS", doc)
        self.assertNotIn("Current benchmark tables link directly to committed JSON artifacts", doc)

    def test_troubleshooting_and_access_docs_cover_recovery_and_fail_closed_calls(self) -> None:
        ts = (REPO_ROOT / "docs" / "guides" / "studio-troubleshooting.md").read_text(encoding="utf-8")
        self.assertIn("Repair the named `connections.json` file or move it away", ts)
        acc = (REPO_ROOT / "docs" / "getting-started" / "access.md").read_text(encoding="utf-8")
        self.assertIn("unknown option", acc)
        self.assertIn("`python3`", acc)
        self.assertIn("`TRAJECTDB_BUILD_LOCAL=1` is run outside a TrajectDB", acc)


if __name__ == "__main__":
    unittest.main()
