# Documentation tests

## Tag an example {#tags}

Put `<!-- test -->` on its own line immediately before a fenced example that a CI runner executes. Use `<!-- illustrative -->` for expected output, diagrams, deployment templates and commands that require a separate environment. Annotate required inputs in prose and keep credentials out of the page.

## How CI runs examples {#ci}

The [CI workflow](https://github.com/future-agi/trajectdb/blob/main/.github/workflows/ci.yml) runs `cargo nextest run --all-targets` through the [Rust gate workflow](https://github.com/future-agi/trajectdb/blob/main/.github/workflows/rust-gate.yml), which the release and private-publish workflows also call. That step sets `TDB_STRICT_SKIPS=1`, so a test that skips through `require_or_skip` in `tests/support/require.rs` because a tool is missing fails instead, and a later step fails the run if a passing test printed a skip line in the nextest JUnit report. That run includes the [documentation example tests](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_docs_ci.rs), which pass the binary Cargo built for the run to the [first-run runner](https://github.com/future-agi/trajectdb/blob/main/scripts/check_docs_snippets.py). The runner starts one Bash session per page in a fresh temporary directory. It executes the marked shell blocks in source order with error handling and pipeline failure checks enabled. It rejects missing annotations, unsupported test languages and pages with no tests. It needs Python 3, Bash, curl and OpenSSL, and the fixed loopback ports in the examples must be free.

The README, installation, quickstart and authentication pages run this way. The same test then runs the [interface runner](https://github.com/future-agi/trajectdb/blob/main/scripts/check_interface_docs.py) for the connect, SDK and protocols-without-an-SDK pages and the HTTP, Native TCP, PGwire and MCP references; both runners use the same fixed ports, so they never run in parallel. The interface runner also needs Node.js 22.6 or later and Go, and it runs the `test pg` examples whenever `psql` is on `PATH` (`--pg` makes a missing `psql` an error and `--no-pg` skips them). `--pg-only` runs only the `test pg` examples and needs neither Node.js nor Go. Without Node.js 22.6 or Go, the test runs the runner with `--pg-only` when `psql` is on `PATH` and prints a skip notice for the other examples; set `TRAJECTDB_REQUIRE_DOC_TOOLCHAIN=1` to make that a failure. With `TDB_REQUIRE_LIVE_PG=1`, which the CI full-suite step sets, a missing `psql` fails the test. The same test file runs the [architecture runner](https://github.com/future-agi/trajectdb/blob/main/scripts/test_architecture_docs.py), which picks its ports at run time. Nextest does not run rustdoc doctests, so the test file compiles the Rust example in the [PostgreSQL CDC guide](../guides/postgresql-cdc.md) from an [identical copy](https://github.com/future-agi/trajectdb/blob/main/tests/support/postgresql_cdc_guide_example.rs) and fails if the two differ.

The [SQL and interface reference tests](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_doc_runners.rs) run the [SQL reference runner](https://github.com/future-agi/trajectdb/blob/main/scripts/check_sql_reference.py) against the binary on a random port, and the [route table check](https://github.com/future-agi/trajectdb/blob/main/scripts/test_generate_interface_docs.py) against the router source. The [benchmark table test](https://github.com/future-agi/trajectdb/blob/main/tests/bench_table_checks.rs) runs the [unit tests](https://github.com/future-agi/trajectdb/blob/main/scripts/test_check_docs_site.py) for the benchmark table, win count, README and ClickHouse multiplier checks in `check_docs_site.py`, using only the standard library. A second test in the same file runs the [unit tests of the TPC-H parity checker](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/test_check_tpch_parity.py), which substitute a stub for DuckDB. The README follows the documentation style rules except on the lines named in `README_KEPT_LINES`, which keep their wording until their rewrite is reviewed. A count of won queries in the README must link a committed JSON artifact under `benchmarks/` that records win counts or the per-query times to count them from, and on any page a count beside such a link must equal one of the artifact's counts. The multiplier check rejects a bare speed ratio against ClickHouse in documentation prose; state what the ratio measures (a median across queries, one query or a tail) and link its artifact. CI does not call the Studio documentation script, so run it locally after changing the Studio pages. A tag alone does not register a new page.

The `sdk-e2e` CI job runs the [SDK README runner](https://github.com/future-agi/trajectdb/blob/main/sdk/test_readme_examples.py). It runs the marked query examples in the TypeScript and Go README files and the HTTP install check in the Python one against a loopback server. With `--library` it also runs the embedded install checks in the Python README and the [embedded guide](../getting-started/embedded.md#python) with the native library built by the job.

The [documentation workflow](https://github.com/future-agi/trajectdb/blob/main/.github/workflows/docs.yml) installs the pinned site packages, checks navigation, source links and example tags, and builds the site with `mkdocs build --strict`. It does not run examples.

## Add a test {#add}

1. Give the reader prerequisites. Use loopback, synthetic data, temporary directories and a bounded readiness check.
2. Add a concrete assertion on a response or stored value. Stop any service started by the example even on failure.
3. Add the page to `PAGES` in the first-run runner or extend a domain runner. For a Rust example, keep an identical copy under `tests/support/` and compare it in the documentation example tests. Run the local commands below from the repository root with a debug binary available.
4. Change the expected output and confirm the check fails. Restore it and rerun before committing.

<!-- illustrative -->
```bash
python3 scripts/check_docs_snippets.py --binary target/debug/trajectdb
python3 scripts/check_interface_docs.py --binary target/debug/trajectdb
python3 scripts/check_sql_reference.py --binary target/debug/trajectdb
python3 sdk/test_readme_examples.py --binary target/debug/trajectdb --library target/debug/libtrajectdb.so
python3 scripts/test_generate_interface_docs.py
python3 scripts/test_architecture_docs.py target/debug/trajectdb
cargo test --test suite_platform -- e2e_docs_ci e2e_doc_runners
python3 scripts/generate_cli_docs.py --check --binary target/debug/trajectdb
python3 scripts/check_docs_site.py
python3 scripts/test_check_docs_site.py
mkdocs build --strict
```

Install the packages from [requirements-docs.txt](https://github.com/future-agi/trajectdb/blob/main/scripts/requirements-docs.txt) in a virtual environment for site checks. To regenerate the CLI, configuration and limits pages, run the generator without `--check` and review the diff.

## Writing and review {#writing}

Describe the tested revision, prerequisites, limits and unsupported cases. Use explicit heading IDs for links. Keep release history in the changelog and measurements next to their source artifacts. Use shared snippets for policies and SDK guides. Record the date of a page review in `last_verified` metadata when the examples have been exercised.
