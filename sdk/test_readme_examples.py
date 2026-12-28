"""Run the published clients' README examples against a fresh loopback server.

With --library, also run the Python embedded install checks (README and embedded guide) with that
native library. The Python examples use the installed `trajectdb` package when the interpreter has
one, else the module in this checkout.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen


SDK = Path(__file__).resolve().parent
EMBEDDED_GUIDE = SDK.parent / "docs/getting-started/embedded.md"
HTTP_CHECK, EMBEDDED_CHECK = "http_install_check", "embedded_install_check"


def tagged_examples(page, language):
    source = page.read_text(encoding="utf-8")
    return re.findall(
        rf"^<!-- test -->\n```{language}\n(.*?)^```$", source, re.MULTILINE | re.DOTALL)


def example(page, language, containing=""):
    blocks = [block for block in tagged_examples(page, language) if containing in block]
    if len(blocks) != 1:
        raise ValueError(f"{page}: expected one <!-- test --> {language} example "
                         f"with {containing!r}, found {len(blocks)}")
    return blocks[0]


def python_env(env):
    if importlib.util.find_spec("trajectdb") is None:
        return dict(env, PYTHONPATH=str(SDK / "python"))
    return dict(env)


def check_output(label, args, expected, **kwargs):
    output = subprocess.check_output(args, text=True, timeout=120, **kwargs).strip()
    if output != expected:
        raise AssertionError(f"{label} expected {expected!r}, got {output!r}")
    print(f"PASS {label}: {output}", flush=True)


def run_embedded(root, env, library):
    env = dict(python_env(env), TRAJECTDB_LIB_PATH=str(library))
    for page in (SDK / "python/README.md", EMBEDDED_GUIDE):
        with tempfile.TemporaryDirectory(dir=root) as work:
            check_output(f"embedded install check in {page.name}",
                         [sys.executable, "-c", example(page, "python", EMBEDDED_CHECK)],
                         EMBEDDED_CHECK, cwd=work, env=env)


def run(root, env, writer_key):
    # Exercise the public ESM export without hitting a package registry.
    package = root / "node_modules/@future-agi/trajectdb"
    (package / "dist").mkdir(parents=True)
    shutil.copy(SDK / "typescript/package.json", package)
    strip_res = subprocess.run([
        "node", "--input-type=module", "-e",
        """import {readFileSync, writeFileSync} from 'node:fs';
           import {stripTypeScriptTypes} from 'node:module';
           if (typeof stripTypeScriptTypes !== 'function') process.exit(2);
           writeFileSync(process.argv[2], stripTypeScriptTypes(readFileSync(process.argv[1], 'utf8')));""",
        SDK / "typescript/trajectdb.ts", package / "dist/trajectdb.js",
    ], cwd=root, env=env)
    if strip_res.returncode == 2:
        shutil.copy(SDK / "typescript/dist/trajectdb.js", package / "dist/trajectdb.js")
    elif strip_res.returncode != 0:
        raise subprocess.CalledProcessError(strip_res.returncode, strip_res.args)
    (root / "query.mjs").write_text(example(SDK / "typescript/README.md", "javascript"))
    (root / "query.go").write_text(example(SDK / "go/README.md", "go"))
    env.update(GOPROXY="off", GOTOOLCHAIN="local")
    # The Node and Go examples count spans with a read key, so they run before the Python check
    # writes one.
    check_output("node README query", ["node", "query.mjs"], "0", cwd=root, env=env)
    check_output("go README query", ["go", "run", root / "query.go"], "0", cwd=SDK / "go", env=env)
    check_output("python README HTTP install check",
                 [sys.executable, "-c", example(SDK / "python/README.md", "python", HTTP_CHECK)],
                 HTTP_CHECK, cwd=root, env=dict(python_env(env), TRAJECTDB_API_KEY=writer_key))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--library", type=Path,
                        help="native library for the embedded install checks (skipped without it)")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            addr = f"127.0.0.1:{sock.getsockname()[1]}"
        key, writer_key = secrets.token_hex(32), secrets.token_hex(32)
        url = f"http://{addr}"
        env = dict(PATH=os.environ["PATH"], HOME=tmp, TMPDIR=tmp)
        server = subprocess.Popen(
            [binary, "serve", "--data", "data", "--bind", addr],
            cwd=tmp, env=dict(env, TRAJECTDB_API_KEYS=f"reader:{key},ingestor:{writer_key}"),
        )
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("test server exited before becoming ready")
                try:
                    with urlopen(f"{url}/readyz", timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise TimeoutError("test server readiness timed out")
            env.update(TRAJECTDB_URL=url, TRAJECTDB_API_KEY=key)
            run(Path(tmp), env, writer_key)
        finally:
            server.terminate()
            server.wait(timeout=30)
        env = dict(PATH=os.environ["PATH"], HOME=tmp, TMPDIR=tmp)
        if args.library:
            run_embedded(Path(tmp), env, args.library.resolve(strict=True))
        else:
            print("skip embedded install checks (no --library)")


if __name__ == "__main__":
    main()
