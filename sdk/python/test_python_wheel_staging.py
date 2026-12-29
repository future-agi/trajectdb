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


    def test_overlapping_staged_input_preserved_and_symlink_dir_rejected(self):
        canonical = {"Windows": "trajectdb.dll", "Darwin": "libtrajectdb.dylib"}.get(
            platform.system(), "libtrajectdb.so"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "sdk"
            source.mkdir()
            for name in ("setup.py", "pyproject.toml", "trajectdb.py", "trajectdb_dlpack.py", "README.md"):
                if (SDK / name).is_file():
                    shutil.copyfile(SDK / name, source / name)

            # 1. Pre-populate build_lib/_trajectdb_native/<canonical> and point TRAJECTDB_LIB_PATH to it.
            build_lib = root / "build_lib_overlap"
            native_dir = build_lib / "_trajectdb_native"
            native_dir.mkdir(parents=True)
            already_staged = native_dir / canonical
            already_staged.write_bytes(b"already-staged-canonical-bytes")
            stale = native_dir / "libtrajectdb-0.9.so"
            stale.write_bytes(b"stale-sibling")

            import importlib.util
            import types
            from unittest.mock import patch

            def run_build_py(target_build_lib: Path, env_lib: Path, mod_name: str):
                fake_setuptools = types.ModuleType("setuptools")
                fake_setuptools.Distribution = type("Distribution", (), {"has_ext_modules": lambda self: False})
                fake_setuptools.setup = lambda **kwargs: None
                fake_cmd = types.ModuleType("setuptools.command")
                fake_bdist = types.ModuleType("setuptools.command.bdist_wheel")
                fake_bdist.bdist_wheel = type("bdist_wheel", (), {"get_tag": lambda self: ("py3", "none", "any")})
                fake_build_py = types.ModuleType("setuptools.command.build_py")
                fake_build_py.build_py = type(
                    "build_py",
                    (),
                    {"__init__": lambda self, *a, **k: None, "run": lambda self: None, "get_outputs": lambda self, **k: []},
                )
                stubs = {
                    "setuptools": fake_setuptools,
                    "setuptools.command": fake_cmd,
                    "setuptools.command.bdist_wheel": fake_bdist,
                    "setuptools.command.build_py": fake_build_py,
                }
                spec = importlib.util.spec_from_file_location(mod_name, source / "setup.py")
                mod = importlib.util.module_from_spec(spec)
                with patch.dict(os.environ, {"TRAJECTDB_LIB_PATH": str(env_lib)}, clear=False), patch.dict(
                    sys.modules, stubs
                ):
                    spec.loader.exec_module(mod)
                cmd = mod.BuildPyWithNativeMeta()
                cmd.build_lib = str(target_build_lib)
                cmd.editable_mode = False
                cmd.run()

            run_build_py(build_lib, already_staged, "test_setup_overlap_mod")
            self.assertTrue(already_staged.is_file())
            self.assertEqual(already_staged.read_bytes(), b"already-staged-canonical-bytes")
            self.assertFalse(stale.exists())

            # 2. Symlinked _trajectdb_native directory pointing outside build_lib must be rejected and sentinel kept.
            if hasattr(os, "symlink"):
                outside = root / "outside_dir"
                outside.mkdir()
                sentinel = outside / canonical
                sentinel.write_bytes(b"outside-sentinel-keep-me")
                build_lib_sym = root / "build_lib_sym"
                build_lib_sym.mkdir()
                os.symlink(outside, build_lib_sym / "_trajectdb_native")
                input_lib = root / "input_lib.so"
                input_lib.write_bytes(b"new-input")
                with self.assertRaises(RuntimeError):
                    run_build_py(build_lib_sym, input_lib, "test_setup_symlink_mod")
                self.assertEqual(sentinel.read_bytes(), b"outside-sentinel-keep-me")

if __name__ == "__main__":
    unittest.main()
