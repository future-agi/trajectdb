#!/usr/bin/env python3
"""Run SQL reference examples with curl against a disposable loopback TrajectDB."""

import argparse
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager

import generate_sql_reference

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PAGES = [
    *sorted((DOCS / "sql").glob("*.md")),
    *(DOCS / "reference" / f"{name}.md" for name in (
        "system-tables", "built-in-tables", "data-types", "table-engines",
        "sql-differences", "unsupported-sql",
    )),
    DOCS / "guides/sql-reference.md",
    DOCS / "ATQL_REFERENCE.md",
    DOCS / "POSTGRES_CLICKHOUSE_PARITY.md",
]


def query(url, sql):
    body = subprocess.check_output([
        "curl", "-q", "--noproxy", "*", "--silent", "--show-error",
        "--max-time", "20", "--header", "Content-Type: application/json",
        "--data-binary", "@-", "--write-out", "\n%{http_code}", url + "/api/v1/query",
    ], input=json.dumps({"query": sql}), text=True)
    payload, status = body.rsplit("\n", 1)
    if status != "200":
        raise ValueError(f"HTTP {status} {payload}")
    result = json.loads(payload)
    if "error" in result:
        raise ValueError(result["error"])
    return result


@contextmanager
def serve(binary, work):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = sock.getsockname()
    bind = f"{address[0]}:{address[1]}"
    url = f"http://{bind}"
    env = {"PATH": f"{binary.parent}{os.pathsep}{os.environ['PATH']}",
           "HOME": str(work), "TMPDIR": str(work), "TDB_URL": url, "NO_PROXY": "*"}
    with subprocess.Popen([
        binary, "serve", "--data", "data", "--bind", bind, "--workers", "2",
        "--drain-secs", "1",
    ], env=env, cwd=work) as server:
        try:
            for _ in range(300):
                if server.poll() is not None:
                    raise RuntimeError("trajectdb serve exited early")
                with socket.socket() as sock:
                    sock.settimeout(0.2)
                    if sock.connect_ex(address) == 0:
                        break
                time.sleep(0.1)
            else:
                raise TimeoutError("serve startup timed out")
            yield env
        finally:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()


def examples(page, work, env):
    contents = page.read_text()
    count = 0
    blocks = list(re.finditer(
        r"^<!-- (test|illustrative) -->\n```(\w+)\n(.*?)^```$", contents, re.M | re.S
    ))
    if len(re.findall(r"^\s*```", contents, re.M)) != 2 * len(blocks):
        raise ValueError(f"{page}: untagged or unterminated example")
    for match in blocks:
        tag, lang, code = match.groups()
        location = f"{page.relative_to(ROOT)}:{contents.count(chr(10), 0, match.start()) + 1}"
        if tag == "illustrative" and lang in ("text", "mermaid"):
            continue
        if tag != "test":
            raise ValueError(f"{location}: executable example must use <!-- test -->")
        if lang == "bash":
            subprocess.run(["bash", "-euo", "pipefail", "-c", code], env=env,
                           cwd=work, check=True, timeout=60)
            count += 1
        elif lang == "sql":
            # Statements in the reference each end with a semicolon on their own last line.
            statements = re.split(r"(?m)(?<=;)[ \t]*\n", code)
            for sql in statements:
                sql = sql.strip()
                if not sql:
                    continue
                if not sql.endswith(";"):
                    raise ValueError(f"{location}: unterminated example {sql}")
                try:
                    result = query(env["TDB_URL"], sql)
                    # Optional expectations are SQL comments, sent unchanged to the server.
                    expected = re.search(r"(?m)^-- expect (.+)$", sql)
                    if expected and result["rows"] != json.loads(expected[1]):
                        raise ValueError(f"unexpected rows {result['rows']}")
                except ValueError as exc:
                    raise ValueError(f"{location}: {sql}\n{exc}") from exc
                count += 1
        else:
            raise ValueError(f"{location}: untested language {lang}")
    print(f"{page.relative_to(ROOT)}: {count} examples")
    return count



BANNED_DDL_PATTERNS = (
    ("bucket_ms(", re.compile(r"\bbucket_ms\s*\(")),
    ("AGGREGATES", re.compile(r"\bAGGREGATES\s+(?:COUNT|SUM|MIN|MAX|AVG|DDSKETCH|HLL)\b", re.I)),
    ("SET GEO RESIDENCY POLICY FOR", re.compile(r"\bSET\s+GEO\s+RESIDENCY\s+POLICY\s+FOR\b", re.I)),
    ("DROP GEO RESIDENCY POLICY FOR", re.compile(r"\bDROP\s+GEO\s+RESIDENCY\s+POLICY\s+FOR\b", re.I)),
    ("REGIONS (...)", re.compile(r"\bREGIONS\s*\(", re.I)),
)


def check_banned_ddl_syntax():
    targets = [ROOT / "README.md", *sorted(DOCS.rglob("*.md"))]
    for path in targets:
        text = path.read_text()
        for label, pattern in BANNED_DDL_PATTERNS:
            m = pattern.search(text)
            if m:
                line = text.count("\n", 0, m.start()) + 1
                raise ValueError(f"{path.relative_to(ROOT)}:{line}: unsupported DDL syntax {label!r}")


def post_json(url, route, data):
    body = subprocess.check_output([
        "curl", "-q", "--noproxy", "*", "--silent", "--show-error",
        "--max-time", "20", "--header", "Content-Type: application/json",
        "--data-binary", "@-", "--write-out", "\n%{http_code}", url + route,
    ], input=json.dumps(data), text=True)
    payload, status = body.rsplit("\n", 1)
    return int(status), json.loads(payload)


def check_readme_rollup_and_residency(binary):
    readme = (ROOT / "README.md").read_text()
    blocks = list(re.finditer(
        r"^<!-- (test|illustrative) -->\n```sql\n(.*?)^```$", readme, re.M | re.S
    ))
    assert blocks, "README.md missing illustrative SQL block"
    sql_block = blocks[0].group(2)
    stmts = [s.strip() for s in re.split(r"(?m)(?<=;)[ \t]*\n", sql_block) if s.strip()]
    rollup_create = next(s for s in stmts if "CREATE ROLLUP VIEW hourly_model_stats" in s)
    rollup_select = next(s for s in stmts if "FROM rollup('hourly_model_stats')" in s)
    geo_set = next(s for s in stmts if "SET GEO RESIDENCY POLICY 'eu_enterprise'" in s)
    verify_sql = next(s for s in stmts if "VERIFY COMPLIANCE" in s)
    traj_sql = next(s for s in stmts if "WHERE s.TRAJECTORY" in s)

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        # Pass 1: execute README statements verbatim, ingest sample spans, verify rollup & residency state
        with serve(binary, work) as env:
            url = env["TDB_URL"]
            for sql in (rollup_create, rollup_select, geo_set, verify_sql, traj_sql):
                query(url, sql)

            ingest_status, ingest_res = post_json(url, "/api/v1/spans/batch", {
                "spans": [
                    {"trace_id": "t-ddl-1", "span_id": "s-1", "project_id": "default", "name": "call1", "kind": "LLM", "model": "gpt-4o", "duration_ms": 100.0, "cost_usd": 0.01},
                    {"trace_id": "t-ddl-2", "span_id": "s-2", "project_id": "default", "name": "call2", "kind": "LLM", "model": "gpt-4o", "duration_ms": 300.0, "cost_usd": 0.03},
                ]
            })
            if ingest_status not in (200, 201):
                raise ValueError(f"ingest failed: HTTP {ingest_status} {ingest_res}")

            for label, check_fn in (
                ("rollup columns", lambda: _assert_readme_state(url)),
            ):
                check_fn()

        # Pass 2: restart server on same data directory to verify persistence across restart
        with serve(binary, work) as env:
            url = env["TDB_URL"]
            span_count = query(url, "SELECT count(*) AS c FROM spans;")["rows"][0]["c"]
            if span_count != 2:
                raise ValueError(f"expected 2 persisted spans after restart, got {span_count}")
            _assert_readme_state(url)
            query(url, "DROP GEO RESIDENCY POLICY 'eu_enterprise';")
            policies_after_drop = query(url, "SHOW GEO RESIDENCY POLICIES;")["rows"]
            if any(r.get("tenant_id") == "eu_enterprise" for r in policies_after_drop):
                raise ValueError(f"eu_enterprise policy still present after DROP: {policies_after_drop}")
            query(url, "DROP ROLLUP VIEW hourly_model_stats;")
    print("README.md rollup/geo-residency DDL + ingest + restart persistence: PASSED")


def _assert_readme_state(url):
    rollup_res = query(url, "SELECT * FROM rollup('hourly_model_stats');")
    required_cols = {"model", "count", "sum_cost_usd", "quantiles_duration_ms_p50", "quantiles_duration_ms_p95", "uniq_trace_id"}
    missing_cols = required_cols - set(rollup_res["columns"])
    if missing_cols:
        raise ValueError(f"rollup missing expected metric columns: {sorted(missing_cols)}")
    rows = [r for r in rollup_res["rows"] if r.get("model") == "gpt-4o"]
    if len(rows) != 1 or rows[0]["count"] != 2 or abs(float(rows[0]["sum_cost_usd"]) - 0.04) > 1e-6 or rows[0]["uniq_trace_id"] != 2:
        raise ValueError(f"unexpected rollup metrics: {rollup_res['rows']}")
    views = query(url, "SHOW ROLLUP VIEWS;")["rows"]
    if not any(v.get("name") == "hourly_model_stats" for v in views):
        raise ValueError(f"hourly_model_stats missing from SHOW ROLLUP VIEWS: {views}")
    policies = query(url, "SHOW GEO RESIDENCY POLICIES;")["rows"]
    eu = [p for p in policies if p.get("tenant_id") == "eu_enterprise"]
    if not eu or eu[0].get("home_region") != "eu-west-1" or "eu-central-1" not in str(eu[0].get("authorized_regions", "")) or "strict" not in str(eu[0].get("mode", "")).lower():
        raise ValueError(f"unexpected SHOW GEO RESIDENCY POLICIES: {policies}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    args = parser.parse_args()
    generate_sql_reference.generate()
    check_banned_ddl_syntax()
    binary = args.binary.resolve(strict=True)
    check_readme_rollup_and_residency(binary)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        with serve(binary, work) as env:
            tables = generate_sql_reference.systems()
            for name, columns in tables.items():
                result = query(env["TDB_URL"], f"SELECT * FROM system.{name} LIMIT 0")
                if result["columns"] != columns:
                    raise ValueError(f"system.{name}: expected {columns}, got {result['columns']}")
            print(f"Verified {len(tables)} system-table column lists against the binary")
            total = sum(examples(page, work, env) for page in PAGES)
            print(f"Passed {total} SQL statements and shell examples")


if __name__ == "__main__":
    main()
