"""Verify an unsaved embedded write survives SIGKILL and recovers on Python reopen.

Also check that neither an interrupted extraction nor a legacy workspace can
replace the committed bundle.
"""
from pathlib import Path
import os
import signal
import subprocess
import sys
import tempfile
import unittest

import trajectdb


def _find_lib():
    if os.environ.get("TRAJECTDB_LIB"):
        return os.environ["TRAJECTDB_LIB"]
    repo = Path(__file__).resolve().parents[2]
    names = ("libtrajectdb.so", "libtrajectdb.dylib", "trajectdb.dll")
    for profile in ("release", "debug"):
        for name in names:
            cand = repo / "target" / profile / name
            if cand.is_file():
                return str(cand)
    return None


def child(path):
    lib = _find_lib()
    db = trajectdb.open(path, lib_path=lib)
    try:
        trajectdb.open(path, lib_path=lib)
    except trajectdb.TrajectEmbeddedError as exc:
        if "already locked" not in str(exc):
            raise
    else:
        raise AssertionError("duplicate open succeeded")
    report = db.ingest_span({"trace_id": f"{1:032x}", "name": "before_exit"})
    if report.get("ingested") != 1:
        raise AssertionError(report)
    print("ACK", flush=True)
    sys.stdin.readline()


@unittest.skipUnless(_find_lib(), "build libtrajectdb or set TRAJECTDB_LIB")
class EmbeddedCrash(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "requires the POSIX file size limit")
    def test_interrupted_extraction_keeps_committed_rows(self):
        lib = _find_lib()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            path = root / "run.tdb"
            with trajectdb.open(str(source), lib_path=lib) as db:
                db.ingest_span({"trace_id": f"{1:032x}", "name": "original"})

            # Entries are extracted in sorted order. Stop the child during the
            # second file, before it can extract any of the database files.
            (source / "!first").write_bytes(b"begin")
            (source / "!second").write_bytes(b"x" * 8192)
            trajectdb.pack_tdb(str(source), str(path), lib_path=lib)
            committed = path.read_bytes()
            result = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "--interrupt-unpack", str(path)],
                env={**os.environ, "TRAJECTDB_LIB": str(Path(lib).resolve())},
                cwd=tmp,
                timeout=30,
            )
            self.assertEqual(result.returncode, -signal.SIGXFSZ)
            # Only the private staging directory exists; no workspace was published.
            partial, = (p for p in root.glob(".run.tdb.*") if p.is_dir())
            self.assertIn(".tmp.session-v1.", partial.name)
            self.assertEqual((partial / "!first").read_bytes(), b"begin")
            self.assertLess((partial / "!second").stat().st_size, 8192)

            with trajectdb.open(str(path), lib_path=lib) as db:
                self.assertEqual(db.query("SELECT name FROM spans")["rows"], [{"name": "original"}])
                self.assertEqual(path.read_bytes(), committed)
            self.assertFalse(partial.exists())

    def test_legacy_workspace_retained_without_replacing_bundle(self):
        lib = _find_lib()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "run.tdb"
            with trajectdb.open(str(path), lib_path=lib) as db:
                db.ingest_span({"trace_id": f"{1:032x}", "name": "original"})
            committed = path.read_bytes()
            # An older native release extracted straight into this directory.
            legacy = path.parent / ".run.tdb.work.123.0"
            legacy.mkdir()
            (legacy / "partial").write_bytes(b"first file")
            with self.assertRaises(trajectdb.TrajectEmbeddedError) as raised:
                trajectdb.open(str(path), lib_path=lib)
            self.assertIn("unverified .tdb workspace", str(raised.exception))
            self.assertIn(str(legacy), str(raised.exception))
            self.assertEqual((legacy / "partial").read_bytes(), b"first file")
            self.assertEqual(path.read_bytes(), committed)
            legacy.rename(path.parent / "retained")
            with trajectdb.open(str(path), lib_path=lib) as db:
                self.assertEqual(db.query("SELECT name FROM spans")["rows"], [{"name": "original"}])

    def test_unsaved_write_survives_process_termination(self):
        lib = _find_lib()
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "a.tdb")
            with subprocess.Popen(
                [sys.executable, __file__, "--child", path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            ) as proc:
                try:
                    self.assertEqual(proc.stdout.readline().strip(), "ACK")
                    with self.assertRaisesRegex(trajectdb.TrajectEmbeddedError, "already locked"):
                        trajectdb.open(path, lib_path=lib)
                finally:
                    proc.kill()
                    proc.wait(timeout=30)
            with trajectdb.open(path, lib_path=lib) as db:
                rows = db.query("SELECT name FROM spans")["rows"]
                self.assertEqual(rows, [{"name": "before_exit"}])
            self.assertEqual(list(Path(tmp).glob(".a.tdb.work.*")), [])


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        child(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "--interrupt-unpack":
        import resource

        lib = _find_lib()
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        # Python ignores SIGXFSZ. Restore the default so the write limit ends the process.
        signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
        resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
        trajectdb.open(sys.argv[2], lib_path=lib)
        raise AssertionError("expected extraction to hit the file size limit")
    else:
        unittest.main()
