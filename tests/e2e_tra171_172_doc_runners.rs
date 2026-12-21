//! CI doc-tests for the SQL reference (TRA-171) and the interface reference (TRA-172).
//!
//! The CI workflow runs `cargo nextest run --all-targets`, so these tests are the CI entry points
//! for two documentation runners:
//!
//! - `scripts/check_sql_reference.py` checks that the generated SQL reference tables are current,
//!   starts the binary built for this run on a random loopback port, compares every `system.*`
//!   column list with that binary, and runs each tagged SQL and shell example in the SQL reference
//!   pages.
//! - `scripts/test_generate_interface_docs.py` compares the HTTP route table in
//!   `docs/interfaces/http-rest-api.md` with the router source.
//!
//! A static check also keeps `docs/operations/schema-migrations.md` in line with the migration
//! behavior table in `docs/sql/statements-ddl.md`.
//!
//! `scripts/check_interface_docs.py` binds the documented fixed loopback ports, so it runs after
//! the first-run runner in `readme_and_getting_started_examples_run_in_ci`
//! (tests/e2e_tra173_175_docs_ci.rs), not here.

use std::path::Path;
use std::process::Command;

fn run_python_check(script: &str, args: &[&str]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new("python3")
        .arg(root.join(script))
        .args(args)
        .current_dir(root)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap_or_else(|err| panic!("start python3 {script}: {err}"));
    assert!(
        output.status.success(),
        "{script} failed with {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn sql_reference_examples_run_in_ci() {
    run_python_check("scripts/test_check_sql_reference.py", &[]);
    run_python_check(
        "scripts/check_sql_reference.py",
        &["--binary", env!("CARGO_BIN_EXE_trajectdb")],
    );
}

#[test]
fn interface_route_table_matches_router_in_ci() {
    run_python_check("scripts/test_generate_interface_docs.py", &[]);
}

/// TRA-171: `docs/sql/statements-ddl.md` (Migration behavior) says a ClickHouse migration needs
/// rewrites for `INSERT ... SELECT` and partition statements and loses `SAMPLE BY` and `CHECK` or
/// `UNIQUE` constraints. The schema migration guide must not repeat the old claim that migration
/// directories run without rewriting.
#[test]
fn schema_migration_guide_names_the_clickhouse_rewrites() {
    let page = include_str!("../docs/operations/schema-migrations.md");
    for stale in [
        "without rewriting DDL syntax",
        "**unchanged**",
        "eliminating manual SQL translation",
    ] {
        assert!(
            !page.contains(stale),
            "docs/operations/schema-migrations.md still says ClickHouse migrations run as \
             written: {stale:?}"
        );
    }
    for named in [
        "INSERT ... SELECT",
        "ATTACH PARTITION",
        "SAMPLE BY",
        "CONSTRAINT ... CHECK",
    ] {
        assert!(
            page.contains(named),
            "docs/operations/schema-migrations.md must name `{named}` among the statements a \
             ClickHouse migration has to rewrite or loses"
        );
    }
}

/// TRA-171: the SQL reference pages show API keys as placeholders such as `<writer-key>`, never
/// as a guessable literal key that a reader could copy into a real role.
#[test]
fn sql_reference_pages_have_no_guessable_api_key_literals() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let docs = root.join("docs");
    let mut pages: Vec<std::path::PathBuf> = std::fs::read_dir(docs.join("sql"))
        .unwrap_or_else(|err| panic!("read docs/sql: {err}"))
        .map(|entry| entry.expect("read docs/sql entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "md"))
        .collect();
    assert!(!pages.is_empty(), "docs/sql has no .md pages");
    for name in [
        "system-tables",
        "built-in-tables",
        "data-types",
        "table-engines",
        "sql-differences",
        "unsupported-sql",
    ] {
        pages.push(docs.join("reference").join(format!("{name}.md")));
    }
    pages.push(docs.join("guides/sql-reference.md"));
    pages.push(docs.join("ATQL_REFERENCE.md"));
    pages.push(docs.join("POSTGRES_CLICKHOUSE_PARITY.md"));
    pages.push(docs.join("operations/schema-migrations.md"));
    for page in &pages {
        let text = std::fs::read_to_string(page)
            .unwrap_or_else(|err| panic!("read {}: {err}", page.display()));
        for (index, line) in text.lines().enumerate() {
            assert!(
                !line.contains("tdb_acme_"),
                "{}:{} shows a literal API key; use a placeholder such as <writer-key>: {line}",
                page.display(),
                index + 1
            );
        }
    }
}
