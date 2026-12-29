"""Setuptools build hook for TrajectDB Python SDK.

When installed from a TrajectDB source checkout (`pip install ./sdk/python`), this hook:
1. Bundles a prebuilt `libtrajectdb.{dylib,so,dll}` (if present in `TRAJECTDB_LIB_PATH`,
   `target/release`, or `target/debug`) into `_trajectdb_native/` inside the wheel.
2. Emits `_trajectdb_build_meta.py` recording the checkout root so `trajectdb.open()` still
   discovers `libtrajectdb` automatically even if `cargo build --release --lib` is run after
   `pip install ./sdk/python` or from a different working directory.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import tempfile
from pathlib import Path

from setuptools import Distribution, setup
from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
from setuptools.command.build_py import build_py as _build_py


def _native_lib_names() -> list[str]:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return ["libtrajectdb.dylib"]
    if sys_name == "windows":
        return ["trajectdb.dll", "libtrajectdb.dll"]
    return ["libtrajectdb.so"]


_CARGO_PKG_NAME_RE = re.compile(r'(?m)^\s*name\s*=\s*"trajectdb"\s*$')


def _is_trajectdb_cargo_toml(cargo_toml: Path) -> bool:
    if not cargo_toml.is_file():
        return False
    try:
        text = cargo_toml.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(_CARGO_PKG_NAME_RE.search(text))


def _is_temporary_path(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    temp_roots: list[Path] = []
    for raw in (tempfile.gettempdir(), "/tmp", "/var/tmp"):
        if raw:
            try:
                temp_roots.append(Path(raw).resolve())
            except OSError:
                pass
    for root in temp_roots:
        if resolved == root or root in resolved.parents:
            return True
    return False


def _detect_repo_root() -> Path | None:
    sdk_dir = Path(__file__).resolve().parent
    candidate = sdk_dir.parent.parent
    if sdk_dir == candidate / "sdk" / "python" and _is_trajectdb_cargo_toml(candidate / "Cargo.toml"):
        return candidate
    return None


def _cargo_target_search_dirs(repo_root: Path | None) -> list[Path]:
    if repo_root is None:
        return []
    dirs: list[Path] = []
    env_target = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if env_target:
        tpath = Path(env_target)
        if not tpath.is_absolute():
            tpath = (repo_root / tpath).resolve()
        dirs.extend([tpath / "release", tpath / "debug"])
    dirs.extend(
        [
            repo_root / "target" / "release",
            repo_root / "target" / "debug",
        ]
    )
    return dirs


def _locate_prebuilt_native_lib(repo_root: Path | None) -> Path | None:
    names = _native_lib_names()
    env_lib = os.environ.get("TRAJECTDB_LIB_PATH")
    if env_lib is not None and env_lib.strip():
        raw = Path(env_lib.strip())
        candidates = [raw]
        if not raw.is_absolute() and repo_root is not None:
            candidates.append(repo_root / raw)
        for p in candidates:
            if p.is_file():
                return p
            if p.is_dir():
                for nm in names:
                    cand = p / nm
                    if cand.is_file():
                        return cand
        raise RuntimeError(
            f"TRAJECTDB_LIB_PATH={env_lib!r} does not resolve to a TrajectDB native library "
            f"(expected one of: {', '.join(names)})"
        )

    sdk_dir = Path(__file__).resolve().parent
    search_dirs: list[Path] = [sdk_dir]
    search_dirs.extend(_cargo_target_search_dirs(repo_root))
    for d in search_dirs:
        for nm in names:
            cand = d / nm
            if cand.is_file():
                return cand
    return None


# Resolve once so the build directory, copied files and wheel metadata agree.
REPO_ROOT = _detect_repo_root()
PREBUILT = _locate_prebuilt_native_lib(REPO_ROOT)


class SDKDistribution(Distribution):
    def has_ext_modules(self) -> bool:
        # Use platlib and a distinct platform build directory for binary wheels.
        return PREBUILT is not None or super().has_ext_modules()


class SDKWheel(_bdist_wheel):
    def get_tag(self) -> tuple[str, str, str]:
        tag = super().get_tag()
        if PREBUILT is None:
            return tag
        # ctypes loads a standalone C ABI library, independent of CPython's ABI.
        return "py3", "none", tag[2]


class BuildPyWithNativeMeta(_build_py):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._extra_outputs: list[str] = []

    def run(self) -> None:
        super().run()
        if getattr(self, "editable_mode", False):
            return

        build_lib = Path(self.build_lib)
        if build_lib.is_symlink():
            raise RuntimeError(f"Refusing symlinked build_lib directory: {build_lib}")
        build_lib.mkdir(parents=True, exist_ok=True)
        resolved_build_lib = build_lib.resolve()
        native_dir = build_lib / "_trajectdb_native"
        if native_dir.is_symlink():
            raise RuntimeError(f"Refusing symlinked native staging directory: {native_dir}")
        if native_dir.exists():
            if not native_dir.is_dir():
                raise RuntimeError(f"Native staging path is not a directory: {native_dir}")
            resolved_native = native_dir.resolve()
            try:
                resolved_native.relative_to(resolved_build_lib)
            except ValueError as exc:
                raise RuntimeError(
                    f"Native staging directory {native_dir} escapes build root {build_lib}"
                ) from exc

        def _is_staged_native_artifact(p: Path) -> bool:
            return (
                not p.is_dir()
                and (
                    p.suffix.lower() in {".so", ".dylib", ".dll"}
                    or ".so." in p.name.lower()
                    or ".dylib." in p.name.lower()
                )
            )

        bundled_name: str | None = None
        staged_dst: Path | None = None
        if PREBUILT is not None:
            native_dir.mkdir(parents=True, exist_ok=True)
            resolved_native = native_dir.resolve()
            try:
                resolved_native.relative_to(resolved_build_lib)
            except ValueError as exc:
                raise RuntimeError(
                    f"Native staging directory {native_dir} escapes build root {build_lib}"
                ) from exc
            canonical_name = _native_lib_names()[0]
            dst = native_dir / canonical_name
            if dst.is_symlink():
                raise RuntimeError(f"Refusing symlinked native destination: {dst}")
            same_as_dst = False
            if dst.exists():
                try:
                    same_as_dst = os.path.samefile(PREBUILT, dst)
                except OSError:
                    same_as_dst = False
            if not same_as_dst:
                # Copy into a private temp file inside native_dir first so an overlapping
                # TRAJECTDB_LIB_PATH or interrupted copy never destroys the source file.
                fd, tmp_name = tempfile.mkstemp(prefix=".trajectdb_stage_", dir=str(native_dir))
                os.close(fd)
                tmp_path = Path(tmp_name)
                try:
                    shutil.copy2(PREBUILT, tmp_path)
                    os.replace(tmp_path, dst)
                except BaseException:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                    raise
            staged_dst = dst
            bundled_name = canonical_name
            self._extra_outputs.append(str(dst))

        # Prune stale native library files only after the replacement is safely staged.
        if native_dir.is_dir() and not native_dir.is_symlink():
            for old in native_dir.iterdir():
                if not _is_staged_native_artifact(old):
                    continue
                if staged_dst is not None:
                    try:
                        if os.path.samefile(old, staged_dst):
                            continue
                    except OSError:
                        pass
                old.unlink()

        meta_path = build_lib / "_trajectdb_build_meta.py"
        persisted_root = (
            REPO_ROOT
            if (REPO_ROOT is not None and not _is_temporary_path(REPO_ROOT))
            else None
        )
        meta_lines = [
            '"""Auto-generated TrajectDB native library discovery metadata."""',
            f"SOURCE_REPO_ROOT = {str(persisted_root)!r}" if persisted_root is not None else "SOURCE_REPO_ROOT = None",
            f"BUNDLED_LIB_NAME = {bundled_name!r}",
            "",
        ]
        meta_path.write_text("\n".join(meta_lines), encoding="utf-8")
        self._extra_outputs.append(str(meta_path))

    def get_outputs(self, include_bytecode: bool = True) -> list[str]:
        outputs = list(super().get_outputs(include_bytecode=include_bytecode))
        for p in self._extra_outputs:
            if p not in outputs:
                outputs.append(p)
        return outputs


setup(
    distclass=SDKDistribution,
    cmdclass={"build_py": BuildPyWithNativeMeta, "bdist_wheel": SDKWheel},
)
