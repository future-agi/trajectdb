import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


SDK = Path(__file__).resolve().parent


class WheelStagingTests(unittest.TestCase):
    def test_versioned_lib_path_bundles_under_canonical_name_and_replaces_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "sdk"
            source.mkdir()
            for name in ("setup.py", "pyproject.toml", "trajectdb.py", "trajectdb_dlpack.py", "README.md"):
                if (SDK / name).is_file():
                    shutil.copyfile(SDK / name, source / name)

            canonical = {"Windows": "trajectdb.dll", "Darwin": "libtrajectdb.dylib"}.get(
                platform.system(), "libtrajectdb.so"
            )
            versioned = {"Windows": "trajectdb-1.12.0.dll", "Darwin": "libtrajectdb-1.12.0.dylib"}.get(
                platform.system(), "libtrajectdb-1.12.0.so"
            )
            old_lib = root / canonical
            old_lib.write_bytes(b"old-canonical-fixture")
            new_lib = root / versioned
            new_lib.write_bytes(b"new-versioned-fixture")

            for step, (lib_file, expected) in enumerate(
                [(old_lib, b"old-canonical-fixture"), (new_lib, b"new-versioned-fixture")]
            ):
                dist = root / f"dist_{step}"
                env = os.environ.copy()
                env["TRAJECTDB_LIB_PATH"] = str(lib_file)
                result = subprocess.run(
                    [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(dist)],
                    cwd=source,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                wheel, = dist.glob("*.whl")
                with zipfile.ZipFile(wheel) as archive:
                    native_entries = [p for p in archive.namelist() if p.startswith("_trajectdb_native/")]
                    self.assertEqual(native_entries, [f"_trajectdb_native/{canonical}"])
                    self.assertEqual(archive.read(f"_trajectdb_native/{canonical}"), expected)


if __name__ == "__main__":
    unittest.main()
