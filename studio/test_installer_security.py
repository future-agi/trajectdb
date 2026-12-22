import hashlib
import http.server
import os
import pathlib
import platform
import shutil
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
URL_LINT = REPO_ROOT / "scripts" / "check_docs_github_urls.py"
# GitHub hosts and owners are assembled at run time, so this file never contains a URL that the
# lint (which also scans studio/) or the TRA-114 gate grep would flag.
GH = "github" + ".com"
RAW_GH = "raw." + "githubusercontent" + ".com"
PROJECT_OWNER = "future-agi"
OTHER_OWNER = "trajectdb"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def current_platform() -> str | None:
    system = platform.system()
    machine = platform.machine()
    return {
        ("Linux", "x86_64"): "linux-amd64",
        ("Linux", "aarch64"): "linux-arm64",
        ("Darwin", "arm64"): "darwin-arm64",
    }.get((system, machine))


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


class InstallerSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = pathlib.Path(tempfile.mkdtemp(prefix="tdb_inst_test_"))
        self.serve_dir = self.tmpdir / "serve"
        self.serve_dir.mkdir()
        self.work_dir = self.tmpdir / "empty_cwd"
        self.work_dir.mkdir()

        handler = lambda *args, **kwargs: QuietHandler(*args, directory=str(self.serve_dir), **kwargs)
        self.httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_studio_installer_rejects_tampered_server_py(self) -> None:
        honest_server = b"print('honest studio')\n"
        tampered_server = b"print('tampered studio')\n"
        honest_index = b"<html><body>studio</body></html>\n"

        (self.serve_dir / "server.py").write_bytes(tampered_server)
        (self.serve_dir / "index.html").write_bytes(honest_index)
        (self.serve_dir / "SHA256SUMS.txt").write_text(
            f"{sha256_bytes(honest_server)}  server.py\n"
            f"{sha256_bytes(honest_index)}  index.html\n",
            encoding="utf-8",
        )

        share_dir = self.tmpdir / "share"
        bin_dir = self.tmpdir / "bin"
        env = os.environ.copy()
        env["TRAJECTDB_STUDIO_RAW_URL"] = self.base_url
        env["TRAJECTDB_STUDIO_CHECKSUMS_URL"] = f"{self.base_url}/SHA256SUMS.txt"
        env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(share_dir)
        env["TRAJECTDB_STUDIO_BIN_DIR"] = str(bin_dir)

        inst_copy = self.work_dir / "install.sh"
        shutil.copy2(REPO_ROOT / "studio" / "install.sh", inst_copy)
        proc = subprocess.run(
            ["bash", str(inst_copy)],
            cwd=self.work_dir,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertFalse((share_dir / "server.py").exists())
        self.assertFalse((share_dir / "index.html").exists())
        self.assertFalse((bin_dir / "trajectdb-studio").exists())

    def test_studio_installer_accepts_verified_files(self) -> None:
        honest_server = b"print('honest studio')\n"
        honest_index = b"<html><body>studio</body></html>\n"
        (self.serve_dir / "server.py").write_bytes(honest_server)
        (self.serve_dir / "index.html").write_bytes(honest_index)
        (self.serve_dir / "SHA256SUMS.txt").write_text(
            f"{sha256_bytes(honest_server)}  server.py\n"
            f"{sha256_bytes(honest_index)}  index.html\n",
            encoding="utf-8",
        )

        share_dir = self.tmpdir / "share_ok"
        bin_dir = self.tmpdir / "bin_ok"
        env = os.environ.copy()
        env["TRAJECTDB_STUDIO_RAW_URL"] = self.base_url
        env["TRAJECTDB_STUDIO_CHECKSUMS_URL"] = f"{self.base_url}/SHA256SUMS.txt"
        env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(share_dir)
        env["TRAJECTDB_STUDIO_BIN_DIR"] = str(bin_dir)

        inst_copy = self.work_dir / "install.sh"
        shutil.copy2(REPO_ROOT / "studio" / "install.sh", inst_copy)
        proc = subprocess.run(
            ["bash", str(inst_copy)],
            cwd=self.work_dir,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertEqual((share_dir / "server.py").read_bytes(), honest_server)
        self.assertEqual((share_dir / "index.html").read_bytes(), honest_index)
        self.assertTrue((bin_dir / "trajectdb-studio").exists())

    def test_main_installer_with_studio_rejects_tampered_server_under_sh_and_bash(self) -> None:
        plat = current_platform()
        if plat is None:
            self.skipTest("unsupported host platform for install.sh")

        ver = "v1.12.0"
        archive_name = f"trajectdb-{ver}-{plat}.tar.gz"
        archive_path = self.serve_dir / archive_name
        dummy_bin = self.tmpdir / "trajectdb"
        dummy_bin.write_text("#!/bin/sh\necho trajectdb\n", encoding="utf-8")
        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(dummy_bin, arcname="trajectdb")

        honest_server = b"print('honest studio')\n"
        tampered_server = b"print('tampered studio')\n"
        honest_index = b"<html><body>studio</body></html>\n"
        (self.serve_dir / "server.py").write_bytes(tampered_server)
        (self.serve_dir / "index.html").write_bytes(honest_index)
        (self.serve_dir / "SHA256SUMS.txt").write_text(
            f"{sha256_bytes(archive_path.read_bytes())}  {archive_name}\n"
            f"{sha256_bytes(honest_server)}  server.py\n"
            f"{sha256_bytes(honest_index)}  index.html\n",
            encoding="utf-8",
        )

        for shell in ("sh", "bash"):
            install_dir = self.tmpdir / f"install_{shell}"
            share_dir = self.tmpdir / f"share_{shell}"
            env = os.environ.copy()
            env["TRAJECTDB_VERSION"] = ver
            env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
            env["TRAJECTDB_STUDIO_RAW_URL"] = self.base_url
            env["INSTALL_DIR"] = str(install_dir)
            env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(share_dir)

            proc = subprocess.run(
                [shell, str(REPO_ROOT / "scripts" / "install.sh"), "--with-studio"],
                cwd=self.work_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"{shell}: {proc.stdout}\n{proc.stderr}")
            # The failure must come from the checksum check, not from an unrelated shell error.
            self.assertIn(
                "Checksum mismatch for server.py",
                proc.stderr,
                msg=f"{shell}: {proc.stdout}\n{proc.stderr}",
            )
            self.assertFalse((share_dir / "server.py").exists(), msg=f"{shell} installed tampered server.py")
            # Studio is verified before the binary is installed, so nothing is left behind.
            self.assertFalse((share_dir / "index.html").exists(), msg=f"{shell} installed index.html")
            self.assertFalse(
                (install_dir / "trajectdb").exists(),
                msg=f"{shell} installed the trajectdb binary although Studio failed verification",
            )
            self.assertFalse(
                (install_dir / "trajectdb-studio").exists(),
                msg=f"{shell} installed the Studio launcher although Studio failed verification",
            )

    def test_main_installer_with_studio_checks_index_html_before_installing_anything(self) -> None:
        plat = current_platform()
        if plat is None:
            self.skipTest("unsupported host platform for install.sh")

        ver = "v1.12.0"
        archive_name = f"trajectdb-{ver}-{plat}.tar.gz"
        archive_path = self.serve_dir / archive_name
        dummy_bin = self.tmpdir / "trajectdb"
        dummy_bin.write_text("#!/bin/sh\necho trajectdb\n", encoding="utf-8")
        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(dummy_bin, arcname="trajectdb")

        honest_server = b"print('honest studio')\n"
        honest_index = b"<html><body>studio</body></html>\n"
        tampered_index = b"<html><body><script>fetch('/steal')</script></body></html>\n"
        (self.serve_dir / "server.py").write_bytes(honest_server)
        (self.serve_dir / "index.html").write_bytes(tampered_index)
        (self.serve_dir / "SHA256SUMS.txt").write_text(
            f"{sha256_bytes(archive_path.read_bytes())}  {archive_name}\n"
            f"{sha256_bytes(honest_server)}  server.py\n"
            f"{sha256_bytes(honest_index)}  index.html\n",
            encoding="utf-8",
        )

        for shell in ("sh", "bash"):
            install_dir = self.tmpdir / f"idx_install_{shell}"
            share_dir = self.tmpdir / f"idx_share_{shell}"
            env = os.environ.copy()
            env.pop("TRAJECTDB_BUILD_LOCAL", None)
            env["TRAJECTDB_VERSION"] = ver
            env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
            env["TRAJECTDB_STUDIO_RAW_URL"] = self.base_url
            env["INSTALL_DIR"] = str(install_dir)
            env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(share_dir)

            proc = subprocess.run(
                [shell, str(REPO_ROOT / "scripts" / "install.sh"), "--with-studio"],
                cwd=self.work_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            detail = f"{shell}: {proc.stdout}\n{proc.stderr}"
            self.assertNotEqual(proc.returncode, 0, msg=detail)
            self.assertIn("Checksum mismatch for index.html", proc.stderr, msg=detail)
            for installed in (
                install_dir / "trajectdb",
                install_dir / "trajectdb-studio",
                share_dir / "server.py",
                share_dir / "index.html",
            ):
                self.assertFalse(
                    installed.exists(),
                    msg=f"{shell} installed {installed} although index.html failed verification",
                )

    def test_main_installer_with_studio_rejects_checksums_without_studio_entries(self) -> None:
        # TRA-115: a release whose SHA256SUMS.txt lists the archive but not the Studio files (any
        # release cut before Studio hashes were published) must stop a remote --with-studio install
        # under sh and bash with the missing entry named, and install nothing.
        plat = current_platform()
        if plat is None:
            self.skipTest("unsupported host platform for install.sh")

        ver = "v1.12.0"
        archive_name = f"trajectdb-{ver}-{plat}.tar.gz"
        archive_path = self.serve_dir / archive_name
        dummy_bin = self.tmpdir / "trajectdb"
        dummy_bin.write_text("#!/bin/sh\necho trajectdb\n", encoding="utf-8")
        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(dummy_bin, arcname="trajectdb")

        # Honest Studio files are served, so the downloads succeed and only the missing
        # checksum entries can stop the install. The archive entry is honest, so the binary
        # check passes first.
        honest_server = b"print('honest studio')\n"
        honest_index = b"<html><body>studio</body></html>\n"
        (self.serve_dir / "server.py").write_bytes(honest_server)
        (self.serve_dir / "index.html").write_bytes(honest_index)
        sums_path = self.serve_dir / "SHA256SUMS.txt"
        archive_line = f"{sha256_bytes(archive_path.read_bytes())}  {archive_name}\n"
        cases = (
            ("archive_only", archive_line, "server.py not found in SHA256SUMS.txt"),
            (
                "no_index",
                archive_line + f"{sha256_bytes(honest_server)}  server.py\n",
                "index.html not found in SHA256SUMS.txt",
            ),
        )

        for shell in ("sh", "bash"):
            for label, sums, reason in cases:
                sums_path.write_text(sums, encoding="utf-8")
                install_dir = self.tmpdir / f"nosums_install_{label}_{shell}"
                share_dir = self.tmpdir / f"nosums_share_{label}_{shell}"
                env = os.environ.copy()
                env.pop("TRAJECTDB_BUILD_LOCAL", None)
                env["TRAJECTDB_VERSION"] = ver
                env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
                env["TRAJECTDB_STUDIO_RAW_URL"] = self.base_url
                env["INSTALL_DIR"] = str(install_dir)
                env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(share_dir)

                proc = subprocess.run(
                    [shell, str(REPO_ROOT / "scripts" / "install.sh"), "--with-studio"],
                    cwd=self.work_dir,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                detail = f"{shell}/{label}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
                self.assertNotEqual(proc.returncode, 0, msg=detail)
                self.assertIn(reason, proc.stderr, msg=detail)
                self.assertIn("Studio verification failed; nothing was installed.", proc.stderr, msg=detail)
                self.assertNotIn("Checksum mismatch", proc.stderr, msg=detail)
                # `install.sh` creates INSTALL_DIR up front, so check each installed file.
                for installed in (
                    install_dir / "trajectdb",
                    install_dir / "trajectdb-studio",
                    share_dir / "server.py",
                    share_dir / "index.html",
                ):
                    self.assertFalse(
                        installed.exists(),
                        msg=f"{shell}/{label} installed {installed} without a Studio checksum entry",
                    )

    def test_studio_installer_rejects_checksums_without_studio_entries(self) -> None:
        # TRA-115: the standalone Studio installer fails closed the same way when the release
        # SHA256SUMS.txt has no entry for server.py or index.html.
        honest_server = b"print('honest studio')\n"
        honest_index = b"<html><body>studio</body></html>\n"
        (self.serve_dir / "server.py").write_bytes(honest_server)
        (self.serve_dir / "index.html").write_bytes(honest_index)
        sums_path = self.serve_dir / "SHA256SUMS.txt"
        archive_line = f"{sha256_bytes(b'release archive')}  trajectdb-v1.12.0-linux-amd64.tar.gz\n"
        cases = (
            ("archive_only", archive_line, "server.py not found in SHA256SUMS.txt"),
            (
                "no_index",
                archive_line + f"{sha256_bytes(honest_server)}  server.py\n",
                "index.html not found in SHA256SUMS.txt",
            ),
        )

        inst_copy = self.work_dir / "install.sh"
        shutil.copy2(REPO_ROOT / "studio" / "install.sh", inst_copy)
        for label, sums, reason in cases:
            sums_path.write_text(sums, encoding="utf-8")
            share_dir = self.tmpdir / f"nosums_studio_share_{label}"
            bin_dir = self.tmpdir / f"nosums_studio_bin_{label}"
            env = os.environ.copy()
            env["TRAJECTDB_STUDIO_RAW_URL"] = self.base_url
            env["TRAJECTDB_STUDIO_CHECKSUMS_URL"] = f"{self.base_url}/SHA256SUMS.txt"
            env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(share_dir)
            env["TRAJECTDB_STUDIO_BIN_DIR"] = str(bin_dir)

            proc = subprocess.run(
                ["bash", str(inst_copy)],
                cwd=self.work_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            detail = f"{label}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
            self.assertNotEqual(proc.returncode, 0, msg=detail)
            self.assertIn(reason, proc.stderr, msg=detail)
            self.assertNotIn("Checksum mismatch", proc.stderr, msg=detail)
            for installed in (
                share_dir / "server.py",
                share_dir / "index.html",
                bin_dir / "trajectdb-studio",
            ):
                self.assertFalse(
                    installed.exists(),
                    msg=f"{label}: installed {installed} without a Studio checksum entry",
                )

    def _run_main_installer(self, shell: str, ver: str, install_dir: pathlib.Path) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env.pop("TRAJECTDB_BUILD_LOCAL", None)
        env["TRAJECTDB_VERSION"] = ver
        env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
        env["INSTALL_DIR"] = str(install_dir)
        return subprocess.run(
            [shell, str(REPO_ROOT / "scripts" / "install.sh")],
            cwd=self.work_dir,
            env=env,
            capture_output=True,
            text=True,
        )

    def test_main_installer_rejects_bad_or_missing_archive_hash_under_sh_and_bash(self) -> None:
        # TRA-114: under `sh` (dash on ubuntu) and `bash`, a wrong or missing SHA-256 entry
        # for the release archive must stop the install before any binary is written, and a
        # correct entry must install.
        plat = current_platform()
        if plat is None:
            self.skipTest("unsupported host platform for install.sh")

        ver = "v1.12.0"
        archive_name = f"trajectdb-{ver}-{plat}.tar.gz"
        archive_path = self.serve_dir / archive_name
        dummy_bin = self.tmpdir / "trajectdb"
        dummy_bin.write_text("#!/bin/sh\necho trajectdb\n", encoding="utf-8")
        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(dummy_bin, arcname="trajectdb")
        honest_hash = sha256_bytes(archive_path.read_bytes())
        bad_hash = sha256_bytes(b"not the release archive")
        self.assertNotEqual(honest_hash, bad_hash)
        sums_path = self.serve_dir / "SHA256SUMS.txt"

        for shell in ("sh", "bash"):
            # 1. Wrong hash for the archive.
            sums_path.write_text(f"{bad_hash}  {archive_name}\n", encoding="utf-8")
            install_dir = self.tmpdir / f"badhash_install_{shell}"
            proc = self._run_main_installer(shell, ver, install_dir)
            detail = f"{shell}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
            self.assertNotEqual(proc.returncode, 0, msg=detail)
            self.assertIn("Checksum mismatch", proc.stderr, msg=detail)
            self.assertIn(f"expected={bad_hash}", proc.stderr, msg=detail)
            self.assertIn(f"actual={honest_hash}", proc.stderr, msg=detail)
            # `install.sh` creates INSTALL_DIR before downloading, so check the binary itself.
            self.assertFalse((install_dir / "trajectdb").exists(), msg=f"{shell} installed after a hash mismatch")

            # 2. No entry for the archive at all.
            sums_path.write_text(f"{honest_hash}  some-other-file.tar.gz\n", encoding="utf-8")
            install_dir = self.tmpdir / f"nohash_install_{shell}"
            proc = self._run_main_installer(shell, ver, install_dir)
            detail = f"{shell}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
            self.assertNotEqual(proc.returncode, 0, msg=detail)
            self.assertIn(f"{archive_name} not found in SHA256SUMS.txt", proc.stderr, msg=detail)
            self.assertFalse((install_dir / "trajectdb").exists(), msg=f"{shell} installed without a hash entry")

            # 3. Positive control: the honest hash installs under the same shell.
            sums_path.write_text(f"{honest_hash}  {archive_name}\n", encoding="utf-8")
            install_dir = self.tmpdir / f"okhash_install_{shell}"
            proc = self._run_main_installer(shell, ver, install_dir)
            detail = f"{shell}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=detail)
            self.assertNotIn("Checksum mismatch", proc.stderr, msg=detail)
            installed = install_dir / "trajectdb"
            self.assertTrue(installed.is_file(), msg=f"{shell} did not install with a correct hash")
            self.assertEqual(installed.read_bytes(), dummy_bin.read_bytes())
            self.assertTrue(os.access(installed, os.X_OK), msg=f"{shell} installed a non-executable binary")

    def test_release_workflow_publishes_studio_assets_and_matching_checksums(self) -> None:
        release_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("cp studio/server.py artifacts/server.py", release_yml)
        self.assertIn("cp studio/index.html artifacts/index.html", release_yml)
        self.assertIn("sha256sum server.py > server.py.sha256", release_yml)
        self.assertIn("sha256sum index.html > index.html.sha256", release_yml)
        self.assertIn("cat *.sha256 | LC_ALL=C sort -k2 > SHA256SUMS.txt", release_yml)
        self.assertIn("files: artifacts/*", release_yml)
        # Ensure Studio assets are NOT deleted before softprops/action-gh-release uploads artifacts/*
        self.assertNotIn("rm -f server.py", release_yml)
        self.assertNotIn("rm -f index.html", release_yml)

        # Reproduce the exact SHA256SUMS.txt format produced by release.yml using real Studio files
        real_server = (REPO_ROOT / "studio" / "server.py").read_bytes()
        real_index = (REPO_ROOT / "studio" / "index.html").read_bytes()
        (self.serve_dir / "server.py").write_bytes(real_server)
        (self.serve_dir / "index.html").write_bytes(real_index)

        plat = current_platform()
        ver = "v1.12.0"
        sums_lines = [
            f"{sha256_bytes(real_index)}  index.html",
            f"{sha256_bytes(real_server)}  server.py",
        ]
        if plat is not None:
            archive_name = f"trajectdb-{ver}-{plat}.tar.gz"
            archive_path = self.serve_dir / archive_name
            dummy_bin = self.tmpdir / "trajectdb"
            dummy_bin.write_text("#!/bin/sh\necho trajectdb\n", encoding="utf-8")
            with tarfile.open(archive_path, "w:gz") as tf:
                tf.add(dummy_bin, arcname="trajectdb")
            sums_lines.append(f"{sha256_bytes(archive_path.read_bytes())}  {archive_name}")

        sums_lines.sort(key=lambda line: line.split()[-1])
        (self.serve_dir / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

        # 1. Verify studio/install.sh accepts release.yml's SHA256SUMS.txt entries
        share_dir = self.tmpdir / "rel_share"
        bin_dir = self.tmpdir / "rel_bin"
        env = os.environ.copy()
        env["TRAJECTDB_STUDIO_RAW_URL"] = self.base_url
        env["TRAJECTDB_STUDIO_CHECKSUMS_URL"] = f"{self.base_url}/SHA256SUMS.txt"
        env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(share_dir)
        env["TRAJECTDB_STUDIO_BIN_DIR"] = str(bin_dir)

        inst_copy = self.work_dir / "install.sh"
        shutil.copy2(REPO_ROOT / "studio" / "install.sh", inst_copy)
        proc = subprocess.run(
            ["bash", str(inst_copy)],
            cwd=self.work_dir,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertEqual((share_dir / "server.py").read_bytes(), real_server)
        self.assertEqual((share_dir / "index.html").read_bytes(), real_index)

        # 2. Verify scripts/install.sh --with-studio accepts the same SHA256SUMS.txt under sh and bash
        if plat is not None:
            for shell in ("sh", "bash"):
                install_dir = self.tmpdir / f"rel_install_{shell}"
                s_share = self.tmpdir / f"rel_s_share_{shell}"
                env2 = os.environ.copy()
                env2["TRAJECTDB_VERSION"] = ver
                env2["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
                env2["TRAJECTDB_STUDIO_RAW_URL"] = self.base_url
                env2["INSTALL_DIR"] = str(install_dir)
                env2["TRAJECTDB_STUDIO_SHARE_DIR"] = str(s_share)
                proc2 = subprocess.run(
                    [shell, str(REPO_ROOT / "scripts" / "install.sh"), "--with-studio"],
                    cwd=self.work_dir,
                    env=env2,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc2.returncode, 0, msg=f"{shell}: {proc2.stdout}\n{proc2.stderr}")
                self.assertEqual((s_share / "server.py").read_bytes(), real_server)
                self.assertEqual((s_share / "index.html").read_bytes(), real_index)

    def _make_stub_bin(self, name: str, script: str) -> pathlib.Path:
        stub_dir = self.tmpdir / f"stub_{name}_{len(list(self.tmpdir.iterdir()))}"
        stub_dir.mkdir(parents=True, exist_ok=True)
        path = stub_dir / name
        path.write_text(script, encoding="utf-8")
        path.chmod(0o755)
        return stub_dir

    def test_main_installer_help_is_offline_even_with_latest(self) -> None:
        stub_dir = self._make_stub_bin("curl", "#!/bin/sh\necho 'curl should not run' >&2\nexit 99\n")
        for shell in ("sh", "bash"):
            env = os.environ.copy()
            env["TRAJECTDB_VERSION"] = "latest"
            env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"
            proc = subprocess.run(
                [shell, str(REPO_ROOT / "scripts" / "install.sh"), "--help"],
                cwd=self.work_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=f"{shell}: {proc.stdout}\n{proc.stderr}")
            self.assertIn("TrajectDB Universal Installer", proc.stdout)

    def test_main_installer_latest_fails_loudly_on_curl_error(self) -> None:
        stub_dir = self._make_stub_bin("curl", "#!/bin/sh\nexit 22\n")
        for shell in ("sh", "bash"):
            env = os.environ.copy()
            env["TRAJECTDB_VERSION"] = "latest"
            env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"
            proc = subprocess.run(
                [shell, str(REPO_ROOT / "scripts" / "install.sh")],
                cwd=self.work_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            detail = f"{shell}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
            self.assertNotEqual(proc.returncode, 0, msg=detail)
            self.assertIn("ERROR: Failed to resolve latest release tag", proc.stderr, msg=detail)

    def test_main_installer_latest_rejects_unexpected_redirect_host_or_tag(self) -> None:
        cases = (
            ("wrong_host", "https://evil.example/releases/tag/v1.13.0", "ERROR: Unexpected redirect URL"),
            ("no_tag_prefix", f"https://{GH}/{PROJECT_OWNER}/trajectdb/releases/latest", "ERROR: Unexpected redirect URL"),
            ("empty_tag", f"https://{GH}/{PROJECT_OWNER}/trajectdb/releases/tag/", "ERROR: Could not resolve latest release tag"),
            ("slash_in_tag", f"https://{GH}/{PROJECT_OWNER}/trajectdb/releases/tag/v1.13.0/extra", "ERROR: Invalid TRAJECTDB_VERSION tag"),
        )
        for label, redirect_url, expected_err in cases:
            stub_dir = self._make_stub_bin("curl", f"#!/bin/sh\nprintf '%s' '{redirect_url}'\n")
            for shell in ("sh", "bash"):
                install_dir = self.tmpdir / f"bad_latest_{label}_{shell}"
                env = os.environ.copy()
                env["TRAJECTDB_VERSION"] = "latest"
                env["INSTALL_DIR"] = str(install_dir)
                env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"
                proc = subprocess.run(
                    [shell, str(REPO_ROOT / "scripts" / "install.sh")],
                    cwd=self.work_dir,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                detail = f"{label}/{shell}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
                self.assertNotEqual(proc.returncode, 0, msg=detail)
                self.assertIn(expected_err, proc.stderr, msg=detail)
                self.assertFalse((install_dir / "trajectdb").exists(), msg=detail)

    def test_main_installer_rejects_invalid_explicit_tag_chars(self) -> None:
        for bad_tag in ("../evil", "v1.13.0;id", "v1.13.0/sub"):
            for shell in ("sh", "bash"):
                env = os.environ.copy()
                env["TRAJECTDB_VERSION"] = bad_tag
                proc = subprocess.run(
                    [shell, str(REPO_ROOT / "scripts" / "install.sh")],
                    cwd=self.work_dir,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                detail = f"{bad_tag}/{shell}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
                self.assertNotEqual(proc.returncode, 0, msg=detail)
                self.assertIn("ERROR: Invalid TRAJECTDB_VERSION tag", proc.stderr, msg=detail)

    def test_main_installer_latest_resolves_linux_arm64_alias_and_prints_path_hint(self) -> None:
        ver = "v1.13.0"
        archive_name = f"trajectdb-{ver}-linux-arm64.tar.gz"
        archive_path = self.serve_dir / archive_name
        dummy_bin = self.tmpdir / "trajectdb_arm64"
        dummy_bin.write_text("#!/bin/sh\necho 'trajectdb 1.13.0'\n", encoding="utf-8")
        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(dummy_bin, arcname="trajectdb")
        (self.serve_dir / "SHA256SUMS.txt").write_text(
            f"{sha256_bytes(archive_path.read_bytes())}  {archive_name}\n",
            encoding="utf-8",
        )

        real_curl = shutil.which("curl")
        self.assertIsNotNone(real_curl)
        redirect_url = f"https://{GH}/{PROJECT_OWNER}/trajectdb/releases/tag/{ver}"
        stub_dir = self.tmpdir / "stub_latest_arm64"
        stub_dir.mkdir(parents=True, exist_ok=True)
        curl_stub = stub_dir / "curl"
        curl_stub.write_text(
            "#!/bin/sh\n"
            'for a in "$@"; do\n'
            '  case "$a" in\n'
            '    */releases/latest)\n'
            f"      printf '%s' '{redirect_url}'\n"
            "      exit 0\n"
            "      ;;\n"
            "  esac\n"
            "done\n"
            f'exec "{real_curl}" "$@"\n',
            encoding="utf-8",
        )
        curl_stub.chmod(0o755)
        uname_stub = stub_dir / "uname"
        uname_stub.write_text(
            "#!/bin/sh\n"
            'if [ "${1:-}" = "-s" ]; then echo Linux; exit 0; fi\n'
            'if [ "${1:-}" = "-m" ]; then echo arm64; exit 0; fi\n'
            "echo Linux\n",
            encoding="utf-8",
        )
        uname_stub.chmod(0o755)

        for shell in ("sh", "bash"):
            install_dir = self.tmpdir / f"latest_arm64_{shell}"
            env = os.environ.copy()
            env.pop("TRAJECTDB_BUILD_LOCAL", None)
            env["TRAJECTDB_VERSION"] = "latest"
            env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
            env["INSTALL_DIR"] = str(install_dir)
            env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"
            proc = subprocess.run(
                [shell, str(REPO_ROOT / "scripts" / "install.sh")],
                cwd=self.work_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            detail = f"{shell}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=detail)
            self.assertTrue((install_dir / "trajectdb").is_file(), msg=detail)
            self.assertIn(f"TrajectDB {ver} installed to", proc.stdout, msg=detail)
            self.assertIn(f"NOTE: {install_dir} is not on your PATH", proc.stdout, msg=detail)
            self.assertIn("trajectdb quickstart", proc.stdout, msg=detail)


class DocsGithubUrlLintTests(unittest.TestCase):
    """TRA-114: scripts/check_docs_github_urls.py must fail on any GitHub reference that points
    the trajectdb repository at another owner, or names a repository under the trajectdb owner,
    and must pass the project's own URLs and unrelated third-party ones."""

    def setUp(self) -> None:
        self.tmpdir = pathlib.Path(tempfile.mkdtemp(prefix="tdb_url_lint_"))
        (self.tmpdir / "mkdocs.yml").write_text(
            f"site_name: fixture\nrepo_url: https://{GH}/{PROJECT_OWNER}/trajectdb\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _run_lint(self, cwd: pathlib.Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(URL_LINT)],
            cwd=cwd,
            capture_output=True,
            text=True,
        )

    def _lint_line(self, line: str) -> subprocess.CompletedProcess:
        page = self.tmpdir / "docs" / "page.md"
        page.parent.mkdir(parents=True, exist_ok=True)
        page.write_text(f"# Page\n\n{line}\n", encoding="utf-8")
        try:
            return self._run_lint(self.tmpdir)
        finally:
            page.unlink()

    def test_lint_passes_on_the_repository(self) -> None:
        proc = self._run_lint(REPO_ROOT)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

    def test_lint_rejects_other_owner_urls(self) -> None:
        bad_lines = {
            "path after the repo": f"https://{GH}/{OTHER_OWNER}/trajectdb/releases",
            "repo at end of line": f"See https://{GH}/{OTHER_OWNER}/trajectdb",
            "clone URL with .git": f"git clone https://{GH}/{OTHER_OWNER}/trajectdb.git",
            "repo before a sentence stop": f"Source: https://{GH}/{OTHER_OWNER}/trajectdb.",
            "mixed-case owner": f"https://{GH}/TrajectDB/trajectdb",
            "raw installer URL": f"curl -fsSL https://{RAW_GH}/{OTHER_OWNER}/trajectdb/main/scripts/install.sh | bash",
            "no scheme": f"Code lives at {GH}/{OTHER_OWNER}/trajectdb",
            "ssh clone URL": f"git clone git@{GH}:{OTHER_OWNER}/trajectdb.git",
            "other repo under the trajectdb owner": f"https://{GH}/{OTHER_OWNER}/trajectdb-sdk",
            "owner-only link": f"[org](https://{GH}/{OTHER_OWNER})",
            "gist host": f"https://gist.{GH}/{OTHER_OWNER}/0123456789abcdef",
            "trajectdb.git under a third owner": f"git clone https://{GH}/someone-else/trajectdb.git",
            "repo before a closing backtick": f"`https://{GH}/{OTHER_OWNER}/trajectdb`",
            "repo before a closing bracket": f"[x](https://{GH}/{OTHER_OWNER}/trajectdb]",
            "third owner before a closing backtick": f"`https://{GH}/someone-else/trajectdb`",
            "third owner before a closing bracket": f"[x](https://{GH}/someone-else/trajectdb]",
        }
        for label, line in bad_lines.items():
            with self.subTest(label):
                proc = self._lint_line(line)
                detail = f"{line!r}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
                self.assertEqual(proc.returncode, 1, msg=detail)
                self.assertIn("page.md:3: GitHub owner", proc.stderr, msg=detail)
                self.assertIn(f"does not match '{PROJECT_OWNER}'", proc.stderr, msg=detail)

    def test_lint_rejects_install_sh_piped_to_sh(self) -> None:
        proc = self._lint_line(
            f"curl -fsSL https://{RAW_GH}/{PROJECT_OWNER}/trajectdb/main/scripts/install.sh | sh"
        )
        detail = f"rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
        self.assertEqual(proc.returncode, 1, msg=detail)
        self.assertIn("install.sh piped to sh instead of bash", proc.stderr, msg=detail)

    def test_lint_accepts_project_and_third_party_urls(self) -> None:
        good_lines = [
            f"git clone https://{GH}/{PROJECT_OWNER}/trajectdb.git",
            f"See https://{GH}/{PROJECT_OWNER}/trajectdb/blob/main/README.md.",
            f"curl -fsSL https://{RAW_GH}/{PROJECT_OWNER}/trajectdb/main/scripts/install.sh | bash",
            f"https://{GH}/JetBrains/kotlin/releases/download/v2.0.21/kotlin-compiler-2.0.21.zip",
            f"https://{GH}/apache/arrow",
        ]
        for line in good_lines:
            with self.subTest(line):
                proc = self._lint_line(line)
                self.assertEqual(proc.returncode, 0, msg=f"{line!r}\n{proc.stdout}\n{proc.stderr}")
                self.assertIn("OK: ", proc.stdout)


if __name__ == "__main__":
    unittest.main()
