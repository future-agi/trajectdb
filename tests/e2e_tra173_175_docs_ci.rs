//! Runs the documentation examples from the Rust suite that CI already executes (TRA-173,
//! TRA-174, TRA-175).
//!
//! The CI workflow runs `cargo nextest run --all-targets`. Nextest does not run rustdoc doctests,
//! and no workflow calls the Python documentation runners, so these tests do both:
//!
//! - `scripts/check_docs_snippets.py` executes the tagged shell examples in `README.md` and the
//!   installation, quickstart and authentication pages against the binary built for this run.
//! - `scripts/test_architecture_docs.py` executes the architecture and guide examples, including
//!   the stateless restart check.
//! - The Rust example in `docs/guides/postgresql-cdc.md` is compiled from an identical copy in
//!   `tests/support/postgresql_cdc_guide_example.rs`. A text comparison fails if they differ.
//! - TRA-170: the Helm install command in `docs/getting-started/installation.md` overrides every
//!   storage class the chart names, so its volume claims can bind on a cluster without that class.
//! - TRA-172: the `test pg` examples run whenever `psql` is present, even without Node.js or Go,
//!   and a missing `psql` fails the test when `TDB_REQUIRE_LIVE_PG=1` (set by CI).
//! - TRA-174: `serve --help` and the parity page state the stateless scratch WAL and the
//!   metadata-only `CREATE INDEX`.
//!
//! Two TRA-173 checks also live here: the raw Kubernetes Secret example must not ship a usable
//! KMS key, and `serve --help` must list only flags that the `serve` parser accepts.

use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

use trajectdb::crypto::aead::KeyRing;

// Compiled for type checking only: calling these functions needs a live PostgreSQL source and a
// destination sink. Keep the file byte-identical to the guide, so rustfmt must not touch it.
#[allow(dead_code)]
#[rustfmt::skip]
#[path = "support/postgresql_cdc_guide_example.rs"]
mod postgresql_cdc_guide_example;

const CDC_GUIDE: &str = include_str!("../docs/guides/postgresql-cdc.md");
const CDC_GUIDE_EXAMPLE: &str = include_str!("support/postgresql_cdc_guide_example.rs");
const HELM_VALUES: &str = include_str!("../deploy/helm/trajectdb/values.yaml");
const INSTALLATION: &str = include_str!("../docs/getting-started/installation.md");
const SECRETS_EXAMPLE: &str = include_str!("../deploy/kubernetes/secrets-example.yaml");
const TRAJECTDB_MAIN: &str = include_str!("../src/bin/trajectdb.rs");

/// Runs a documentation runner, fails on a non-zero exit, and returns its stdout.
fn run_docs_runner(script: &str, args: &[&str]) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new("python3")
        .arg(root.join(script))
        .args(args)
        .current_dir(root)
        .output()
        .unwrap_or_else(|err| panic!("start python3 {script}: {err}"));
    assert!(
        output.status.success(),
        "{script} failed with {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Returns `(tag line, body)` for each fenced `rust` block. The tag line is the line immediately
/// above the opening fence, as in `scripts/check_docs_site.py`.
fn rust_blocks(page: &str) -> Vec<(&str, String)> {
    let lines: Vec<&str> = page.lines().collect();
    let mut blocks = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let opening = lines[i].trim();
        let marker = if opening.starts_with("```") {
            '`'
        } else if opening.starts_with("~~~") {
            '~'
        } else {
            i += 1;
            continue;
        };
        let fence_len = opening.chars().take_while(|&c| c == marker).count();
        let fence = &opening[..fence_len];
        let language = opening[fence_len..].trim();
        let tag = if i > 0 { lines[i - 1].trim() } else { "" };
        let start = i + 1;
        let end = start
            + lines[start..]
                .iter()
                .position(|line| line.trim() == fence)
                .unwrap_or_else(|| panic!("line {}: unterminated fence", i + 1));
        if language == "rust" {
            blocks.push((tag, lines[start..end].join("\n")));
        }
        i = end + 1;
    }
    blocks
}

/// Set to `1` to fail, instead of skipping, when the interface runner's Node.js 22.6+ or Go
/// toolchain is missing.
const REQUIRE_INTERFACE_TOOLCHAIN: &str = "TRAJECTDB_REQUIRE_DOC_TOOLCHAIN";

/// The CI full-suite step sets this to `1` (`tests/tra103_live_pg_gate.rs` pins that). When it is
/// set, a missing `psql` fails the test instead of skipping the `test pg` examples (TRA-172).
const REQUIRE_LIVE_PG: &str = "TDB_REQUIRE_LIVE_PG";

fn env_is_one(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1")
}

fn tool_runs(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn readme_and_getting_started_examples_run_in_ci() {
    let binary = env!("CARGO_BIN_EXE_trajectdb");
    run_docs_runner("scripts/check_docs_snippets.py", &["--binary", binary]);

    // TRA-170, TRA-172: `check_interface_docs.py` runs the connect and SDK/ingestion pages and the
    // HTTP, Native TCP, PGwire/Flight and MCP references. It binds the same fixed loopback ports
    // (4317, 4318, 5432, 9000) as the first-run runner, so it runs here, after it, and never in a
    // parallel test. Its TypeScript and Go examples need Node.js 22.6+ and Go. The `test pg`
    // examples need only `psql`, so they also run without those toolchains (TRA-172).
    let node = tool_runs("node", &["--experimental-strip-types", "-e", "process.exit(0)"]);
    let go = tool_runs("go", &["version"]);
    let psql = tool_runs("psql", &["--version"]);
    assert!(
        psql || !env_is_one(REQUIRE_LIVE_PG),
        "{REQUIRE_LIVE_PG}=1, but psql is not on PATH, so the `test pg` examples in \
         scripts/check_interface_docs.py cannot run"
    );
    if node && go {
        // No `--pg`: this is the shape of the direct call in the CI sdk-e2e job, which must still
        // run the `test pg` examples whenever `psql` is on PATH (TRA-170).
        let stdout = run_docs_runner("scripts/check_interface_docs.py", &["--binary", binary]);
        let skipped: Vec<&str> = stdout.lines().filter(|l| l.starts_with("skip ")).collect();
        assert!(
            !psql || skipped.is_empty(),
            "psql is on PATH, but scripts/check_interface_docs.py without --pg skipped: {skipped:?}"
        );
    } else {
        assert!(
            !env_is_one(REQUIRE_INTERFACE_TOOLCHAIN),
            "{REQUIRE_INTERFACE_TOOLCHAIN}=1, but scripts/check_interface_docs.py cannot run: \
             Node.js 22.6+ found: {node}, Go found: {go}"
        );
        if psql {
            run_docs_runner(
                "scripts/check_interface_docs.py",
                &["--binary", binary, "--pg-only"],
            );
        }
        eprintln!(
            "SKIPPED the scripts/check_interface_docs.py examples that need Node.js 22.6+ and Go \
             (Node.js 22.6+ found: {node}, Go found: {go}; psql examples ran: {psql}); set \
             {REQUIRE_INTERFACE_TOOLCHAIN}=1 to fail instead"
        );
    }
}

#[test]
fn architecture_and_guide_examples_run_in_ci() {
    run_docs_runner(
        "scripts/test_architecture_docs.py",
        &[env!("CARGO_BIN_EXE_trajectdb")],
    );
}

#[test]
fn postgresql_cdc_guide_rust_example_is_compiled_in_ci() {
    let blocks = rust_blocks(CDC_GUIDE);
    assert_eq!(
        blocks.len(),
        1,
        "docs/guides/postgresql-cdc.md: compile every rust block from tests/support and \
         compare it here"
    );
    let (tag, body) = &blocks[0];
    assert_eq!(
        *tag, "<!-- test -->",
        "docs/guides/postgresql-cdc.md: the Rust example must stay tagged as a test"
    );
    assert_eq!(
        body.trim_end(),
        CDC_GUIDE_EXAMPLE.trim_end(),
        "docs/guides/postgresql-cdc.md and tests/support/postgresql_cdc_guide_example.rs differ; \
         change both so CI compiles the published example"
    );
}

/// TRA-170: the chart's shard and Raft volume claims default to a named storage class
/// (`fast-nvme`). A cluster without that class, such as a stock or kind cluster, leaves the claims
/// `Pending`, so `helm --wait` in the documented install never finishes. The install command must
/// override every non-empty `<section>.storageClassName` that `values.yaml` sets.
#[test]
fn helm_install_overrides_every_named_chart_storage_class() {
    let mut section = "";
    let mut classes = Vec::new();
    for line in HELM_VALUES.lines() {
        if !line.starts_with([' ', '#']) && line.ends_with(':') {
            section = line.trim_end_matches(':');
        } else if let Some(value) = line.strip_prefix("  storageClassName:") {
            let class = value
                .split_once('#')
                .map_or(value, |(before, _)| before)
                .trim()
                .trim_matches('"');
            classes.push((section, class));
        }
    }
    let sections: Vec<&str> = classes.iter().map(|&(section, _)| section).collect();
    assert!(
        sections.contains(&"shards") && sections.contains(&"raft"),
        "deploy/helm/trajectdb/values.yaml: expected shards.storageClassName and \
         raft.storageClassName, found {classes:?}"
    );
    let install = INSTALLATION
        .split_once("helm upgrade --install trajectdb")
        .and_then(|(_, rest)| rest.split_once("```"))
        .map(|(command, _)| command)
        .expect("docs/getting-started/installation.md: missing the helm install command");
    for (section, class) in classes.iter().filter(|(_, class)| !class.is_empty()) {
        let key = format!("{section}.storageClassName=");
        assert!(
            install.contains(&format!("--set-string {key}"))
                || install.contains(&format!("--set {key}")),
            "docs/getting-started/installation.md: the helm install keeps the chart's \
             {section}.storageClassName ({class:?}); pass an existing StorageClass for it"
        );
    }
}

/// TRA-174: `serve --help` must not call stateless mode zero-local-WAL. Only spans go to object
/// storage; the WAL and evaluation store live in per-process scratch, so the records they hold
/// do not survive a restart (docs/architecture/deployment-modes.md).
#[test]
fn serve_help_states_what_stateless_mode_keeps_in_scratch() {
    let out = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(["serve", "--help"])
        .output()
        .expect("run trajectdb serve --help");
    assert!(out.status.success(), "trajectdb serve --help failed: {}", out.status);
    let help = String::from_utf8_lossy(&out.stdout);
    let line = help
        .lines()
        .map(str::trim_start)
        .find(|l| l.starts_with("--stateless-s3 "))
        .unwrap_or_else(|| panic!("serve --help has no --stateless-s3 line:\n{help}"));
    assert!(
        !line.to_ascii_lowercase().contains("zero-local"),
        "--stateless-s3 help still promises no local WAL: {line}"
    );
    assert!(
        line.contains("per-process scratch") && line.contains("lost on restart"),
        "--stateless-s3 help must say that scratch-held records are lost on restart: {line}"
    );
}

/// TRA-174: `CREATE INDEX` records catalog metadata and builds no index, so the parity page must
/// not list it as an available secondary index next to PostgreSQL B-Tree/GIN/BRIN.
#[test]
fn parity_page_marks_create_index_as_metadata_only() {
    let parity = include_str!("../docs/POSTGRES_CLICKHOUSE_PARITY.md");
    let rows: Vec<&str> = parity
        .lines()
        .filter(|l| l.starts_with('|') && l.contains("CREATE INDEX"))
        .collect();
    assert!(
        !rows.is_empty(),
        "docs/POSTGRES_CLICKHOUSE_PARITY.md: expected a CREATE INDEX row"
    );
    for row in rows {
        assert!(
            row.contains("Metadata only") && !row.contains("| Available |"),
            "docs/POSTGRES_CLICKHOUSE_PARITY.md: CREATE INDEX builds no index; mark the row \
             metadata only: {row}"
        );
    }
}

/// TRA-173: a user who copies the raw Secret example and forgets to replace the KMS value must get
/// a startup error, not data encrypted under a key published in this repository.
#[test]
fn raw_secret_example_kms_key_is_rejected_placeholder() {
    let spec = SECRETS_EXAMPLE
        .lines()
        .find_map(|line| line.trim().strip_prefix("kms-keys:"))
        .expect("deploy/kubernetes/secrets-example.yaml: no kms-keys entry")
        .trim()
        .trim_matches('\'');
    assert!(
        KeyRing::parse_spec(spec).is_err(),
        "deploy/kubernetes/secrets-example.yaml: kms-keys {spec} parses as a usable KeyRing; ship \
         a placeholder that KeyRing::parse_spec rejects"
    );
    assert!(
        SECRETS_EXAMPLE.contains("openssl rand -hex 32"),
        "deploy/kubernetes/secrets-example.yaml must say how to generate a fresh key"
    );
}

/// Flags registered in `cmd_serve`'s `ParsedArgs::parse` call (value list and switch list).
fn serve_parser_flags() -> HashSet<&'static str> {
    let (_, body) = TRAJECTDB_MAIN
        .split_once("fn cmd_serve(")
        .expect("src/bin/trajectdb.rs: no fn cmd_serve");
    let (_, call) = body
        .split_once("ParsedArgs::parse(")
        .expect("cmd_serve: no ParsedArgs::parse call");
    let (lists, _) = call
        .split_once(")?;")
        .expect("cmd_serve: cannot find the end of the ParsedArgs::parse call");
    lists
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|s| s.starts_with("--"))
        .collect()
}

/// TRA-173: `serve --help` listed `--object-store-prefixes`, which the `serve` parser rejects with
/// "unknown flag". Every flag in the help's flag column must be one that `serve` accepts.
#[test]
fn serve_help_lists_only_flags_that_serve_accepts() {
    let accepted = serve_parser_flags();
    assert!(
        accepted.contains("--object-store-prefix") && accepted.contains("--allow-insecure-bind"),
        "could not read cmd_serve's parser lists from src/bin/trajectdb.rs: {accepted:?}"
    );
    let output = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(["serve", "--help"])
        .output()
        .expect("run trajectdb serve --help");
    assert!(
        output.status.success(),
        "trajectdb serve --help failed with {}",
        output.status
    );
    let help = String::from_utf8_lossy(&output.stdout);
    let mut listed = 0usize;
    for line in help.lines().map(str::trim_start) {
        if !line.starts_with("--") {
            continue;
        }
        // The flag column ends at the first run of two spaces; the rest is the description.
        let column = line.split_once("  ").map_or(line, |(flags, _)| flags);
        for flag in column.split_whitespace().filter(|t| t.starts_with("--")) {
            listed += 1;
            assert!(
                accepted.contains(flag),
                "serve --help lists {flag}, but the serve parser rejects it as an unknown flag"
            );
        }
    }
    assert!(
        listed >= 20,
        "serve --help listed only {listed} flags; the help layout changed, update this test"
    );
}
