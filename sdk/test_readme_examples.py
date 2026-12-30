"""Run the published clients' README query examples against a fresh loopback server."""
import argparse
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


def example(client, language):
    source = (SDK / client / "README.md").read_text()
    blocks = re.findall(
        rf"^<!-- test -->\n```{language}\n(.*?)^```$",
        source,
        re.MULTILINE | re.DOTALL,
    )
    if len(blocks) != 1:
        raise ValueError(
            f"expected one <!-- test --> {language} example in {client}/README.md"
        )
    return blocks[0]


def run(root, env):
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
    (root / "query.mjs").write_text(example("typescript", "javascript"))
    (root / "query.go").write_text(example("go", "go"))
    env.update(PYTHONPATH=str(SDK / "python"), GOPROXY="off", GOTOOLCHAIN="local")
    for args, cwd in (
        ([sys.executable, "-c", example("python", "python")], root),
        (["node", "query.mjs"], root),
        (["go", "run", root / "query.go"], SDK / "go"),
    ):
        output = subprocess.check_output(args, text=True, cwd=cwd, env=env, timeout=120).strip()
        if output != "0":
            raise AssertionError(f"{args[0]} expected an empty spans table, got {output!r}")
        print(f"{args[0]} README query returned {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            addr = f"127.0.0.1:{sock.getsockname()[1]}"
        key = secrets.token_hex(32)
        url = f"http://{addr}"
        env = dict(PATH=os.environ["PATH"], HOME=tmp, TMPDIR=tmp)
        server = subprocess.Popen(
            [binary, "serve", "--data", "data", "--bind", addr],
            cwd=tmp, env=dict(env, TRAJECTDB_API_KEYS=f"reader:{key}"),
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
            run(Path(tmp), env)
        finally:
            server.terminate()
            server.wait(timeout=30)


if __name__ == "__main__":
    main()
