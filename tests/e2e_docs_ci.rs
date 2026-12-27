//! Runs the documentation examples from the Rust suite that CI already executes.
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
//! - The Helm install command in `docs/getting-started/installation.md` overrides every
//!   storage class the chart names, so its volume claims can bind on a cluster without that class.
//! - The `test pg` examples run whenever `psql` is present, even without Node.js or Go,
//!   and a missing `psql` fails the test when `TDB_REQUIRE_LIVE_PG=1` (set by CI).
//! - `serve --help` and the parity page state the stateless scratch WAL and the
//!   metadata-only `CREATE INDEX`, and `serve --help` lists `--compression-profile`.
//! - Retired claims (zero-local stateless mode, petabyte/zettabyte
//!   scale, setup times, unbounded exports, server-side `rotate_encryption_key`, drop-in
//!   migration suites) stay off the pages that carried them, and their replacements stay.
//! - Benchmark labels and the research lineage no longer call query `COUNT(DISTINCT)`
//!   an HLL++ sketch.
//! - Docs lines that repeat the SearchBench 57/57 count say it is a historical run from
//!   an unrecorded earlier commit.
//!
//! Two checks also live here: the raw Kubernetes Secret example must not ship a usable
//! KMS key, and `serve --help` must list only flags that the `serve` parser accepts. The
//! deployment guide must not print usable KeyRing keys either, and no page may pass an API key
//! on the command line with `--api-key`.
//!
//! Every sentence of the two ClickHouse retention warnings names TTL.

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

/// The CI full-suite step sets this to `1` (`tests/live_pg_ci_gate.rs` pins that). When it is
/// set, a missing `psql` fails the test instead of skipping the `test pg` examples.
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

    // `check_interface_docs.py` runs the connect, SDK/ingestion and
    // protocols-without-an-SDK pages and the HTTP, Native TCP, PGwire/Flight and MCP references.
    // It binds the same fixed loopback ports (4317, 4318, 5432, 9000) as the first-run runner, so
    // it runs here, after it, and never in a parallel test. Its TypeScript and Go examples need
    // Node.js 22.6+ and Go. The `test pg` examples need only `psql`, so they also run without
    // those toolchains.
    let node = tool_runs("node", &["--experimental-strip-types", "-e", "process.exit(0)"]);
    let go = tool_runs("go", &["version"]);
    let psql = tool_runs("psql", &["--version"]);
    assert!(
        psql || !env_is_one(REQUIRE_LIVE_PG),
        "{REQUIRE_LIVE_PG}=1, but psql is not on PATH, so the `test pg` examples in \
         scripts/check_interface_docs.py cannot run"
    );
    if let Some(var) = crate::require::strict_var(crate::require::Capability::LivePg) {
        assert!(
            psql,
            "{var}=1, but psql is not on PATH, so the `test pg` examples in \
             scripts/check_interface_docs.py cannot run"
        );
    }
    if node && go {
        // No `--pg`: this is the shape of the direct call in the CI sdk-e2e job, which must still
        // run the `test pg` examples whenever `psql` is on PATH.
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
        // Fails under TDB_STRICT_SKIPS=1 (the Rust gate installs Node.js 22 and Go for this) or
        // REQUIRE_INTERFACE_TOOLCHAIN; otherwise prints one skip line.
        crate::require::require_or_skip(
            crate::require::Capability::DocToolchain,
            &format!(
                "scripts/check_interface_docs.py did not run the examples that need Node.js 22.6+ \
                 and Go (Node.js 22.6+ found: {node}, Go found: {go}; psql examples ran: {psql}); \
                 set {REQUIRE_INTERFACE_TOOLCHAIN}=1 to fail instead"
            ),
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

/// The chart's shard and Raft volume claims default to a named storage class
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

/// `serve --help` must not call stateless mode zero-local-WAL. Only spans go to object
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

/// `CREATE INDEX` records catalog metadata and builds no index, so the parity page must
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

/// The topology table states the Multi-Raft durability guarantee as quorum survival, which is what
/// the RPO / RTO table in the backup guide states. It must not promise zero data loss.
#[test]
fn concepts_multi_raft_row_states_quorum_survival_not_rpo_zero() {
    let concepts = include_str!("../docs/getting-started/concepts.md");
    let row = concepts
        .lines()
        .find(|l| l.starts_with("| **Distributed Multi-Raft + Coordinator**"))
        .expect("docs/getting-started/concepts.md: no Multi-Raft topology row");
    assert!(
        row.contains(
            "Acknowledged writes to a Multi-Raft shard survive the loss of any minority of its replicas"
        ),
        "docs/getting-started/concepts.md: the Multi-Raft row must state quorum survival: {row}"
    );
    for claim in [
        "RPO = 0",
        "zero committed data loss",
        "cluster DDL replication (`MultiRaftCmd::ExecuteDdl`)",
    ] {
        assert!(
            !row.contains(claim),
            "docs/getting-started/concepts.md: the Multi-Raft row must not claim '{claim}': {row}"
        );
    }
    // DDL is applied by each replica's own binary, so the row points at the mixed-version limits.
    assert!(
        row.contains("mixed-version clusters follow the limits in [Upgrades]"),
        "docs/getting-started/concepts.md: the Multi-Raft row must link the mixed-version DDL limits: {row}"
    );
}

/// A user who copies the raw Secret example and forgets to replace the KMS value must get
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

/// `serve --help` listed `--object-store-prefixes`, which the `serve` parser rejects with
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

/// `serve` accepts `--compression-profile` (and `TRAJECTDB_COMPRESSION_PROFILE`), and
/// docs/architecture/lossless-compression.md tells users to pass it to `serve`, so `serve --help`
/// must list it with its values and environment variable.
#[test]
fn serve_help_lists_compression_profile() {
    assert!(
        serve_parser_flags().contains("--compression-profile"),
        "cmd_serve's parser no longer accepts --compression-profile; update this test"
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
    let line = help
        .lines()
        .map(str::trim_start)
        .find(|l| l.starts_with("--compression-profile "))
        .unwrap_or_else(|| panic!("serve --help has no --compression-profile line:\n{help}"));
    for needle in ["fast", "balanced", "max_ratio", "TRAJECTDB_COMPRESSION_PROFILE"] {
        assert!(
            line.contains(needle),
            "serve --help --compression-profile line must mention {needle}: {line}"
        );
    }
}

const LINEAGE: &str = include_str!("../docs/architecture/research-lineage-1920-2026.md");
const MEMORY_AND_STORAGE: &str = include_str!("../docs/MEMORY_AND_STORAGE.md");
const PRODUCTION_DEPLOYMENT: &str = include_str!("../docs/operations/production-deployment.md");
const MIGRATION_CLICKHOUSE: &str = include_str!("../docs/MIGRATION_CLICKHOUSE.md");
const CLICKHOUSE_TUNING: &str = include_str!("../docs/operations/clickhouse-tuning.md");
const SEARCH_AND_INDEXING: &str = include_str!("../docs/SEARCH_AND_INDEXING.md");
const ENGINE_INTERNALS: &str = include_str!("../docs/architecture/engine-internals.md");
const MKDOCS_YML: &str = include_str!("../mkdocs.yml");

/// Stateless mode keeps a per-process scratch WAL and evaluation store (src/engine.rs picks a
/// temp-dir storage root when `stateless_s3` is set), so it is not free of local state.
const STATELESS_DISK_CLAIMS: &[&str] = &["zero local", "zero-local", "zero-disk"];

/// No committed artifact backs these scale claims.
const SCALE_CLAIMS: &[&str] = &["petabyte", "zettabyte", "pb/zb", "→ zb"];

/// Retired documentation claims that must not reappear on the listed pages. Each entry
/// is a page, its text, and lowercase phrases that page must not contain again. Besides the two
/// lists above: setup-time claims have no measurement behind them, HTTP Arrow and Parquet
/// exports build the whole result in RAM before encoding, `rotate_encryption_key` is a Rust API
/// rather than a server rotation step, and `CREATE TABLE IF NOT EXISTS spans` alone does not make
/// a migration suite run unchanged (the migration behavior table in docs/sql/statements-ddl.md).
const RETIRED_DOC_CLAIMS: &[(&str, &str, &[&str])] = &[
    (
        "docs/architecture/research-lineage-1920-2026.md",
        LINEAGE,
        STATELESS_DISK_CLAIMS,
    ),
    (
        "docs/architecture/research-lineage-1920-2026.md",
        LINEAGE,
        SCALE_CLAIMS,
    ),
    (
        "docs/architecture/research-lineage-1920-2026.md",
        LINEAGE,
        &["1920", "cves", "moat"],
    ),
    (
        "docs/architecture/engine-internals.md",
        include_str!("../docs/architecture/engine-internals.md"),
        STATELESS_DISK_CLAIMS,
    ),
    (
        "docs/architecture/engine-internals.md",
        include_str!("../docs/architecture/engine-internals.md"),
        SCALE_CLAIMS,
    ),
    (
        "docs/getting-started/concepts.md",
        include_str!("../docs/getting-started/concepts.md"),
        STATELESS_DISK_CLAIMS,
    ),
    (
        "docs/getting-started/concepts.md",
        include_str!("../docs/getting-started/concepts.md"),
        &["5-minute"],
    ),
    (
        "docs/getting-started/installation.md",
        INSTALLATION,
        STATELESS_DISK_CLAIMS,
    ),
    (
        "docs/getting-started/installation.md",
        INSTALLATION,
        &["under two minutes"],
    ),
    (
        "docs/getting-started/quickstart.md",
        include_str!("../docs/getting-started/quickstart.md"),
        &["5-minute"],
    ),
    (
        "docs/operations/production-deployment.md",
        include_str!("../docs/operations/production-deployment.md"),
        STATELESS_DISK_CLAIMS,
    ),
    (
        "docs/operations/production-deployment.md",
        include_str!("../docs/operations/production-deployment.md"),
        &["zero persistent local"],
    ),
    (
        "docs/operations/troubleshooting.md",
        include_str!("../docs/operations/troubleshooting.md"),
        SCALE_CLAIMS,
    ),
    (
        "docs/MEMORY_AND_STORAGE.md",
        MEMORY_AND_STORAGE,
        STATELESS_DISK_CLAIMS,
    ),
    (
        "docs/MEMORY_AND_STORAGE.md",
        MEMORY_AND_STORAGE,
        &["64 mib buffer cap"],
    ),
    (
        "docs/MEMORY_AND_STORAGE.md",
        MEMORY_AND_STORAGE,
        &["rotating the active key (`rotate_encryption_key`)"],
    ),
    (
        "docs/ARCHITECTURE.md",
        include_str!("../docs/ARCHITECTURE.md"),
        &["zero-copy pyarrow", "no 64 mib cap"],
    ),
    (
        "docs/guides/developer-cheatsheet.md",
        include_str!("../docs/guides/developer-cheatsheet.md"),
        &["in 30 seconds"],
    ),
    (
        "docs/guides/postgresql-cdc.md",
        include_str!("../docs/guides/postgresql-cdc.md"),
        &["(2 minutes)"],
    ),
    (
        "docs/guides/best-practices.md",
        include_str!("../docs/guides/best-practices.md"),
        SCALE_CLAIMS,
    ),
    (
        "docs/sql/statements-ddl.md",
        include_str!("../docs/sql/statements-ddl.md"),
        &["suites to run unchanged"],
    ),
    // the psql example named a CA file the page never produced, and the Python import
    // worked only from the repository root.
    (
        "docs/ZERO_SDK_QUICKSTART.md",
        include_str!("../docs/ZERO_SDK_QUICKSTART.md"),
        &["sslrootcert=ca.pem", "from sdk.python.trajectdb"],
    ),
    // `MemoryTier` in src/memory/mod.rs has six tiers, so no page, table description
    // or module comment may call the memories four-tier.
    (
        "docs/ATQL_REFERENCE.md",
        include_str!("../docs/ATQL_REFERENCE.md"),
        &["4-tier"],
    ),
    (
        "docs/POSTGRES_CLICKHOUSE_PARITY.md",
        include_str!("../docs/POSTGRES_CLICKHOUSE_PARITY.md"),
        &["4-tier"],
    ),
    (
        "src/query/executor.rs",
        include_str!("../src/query/executor.rs"),
        &["4-tier"],
    ),
    (
        "src/memory/mod.rs",
        include_str!("../src/memory/mod.rs"),
        &["4-tier"],
    ),
    // key rotation is two-stage (docs/operations/key-management.md), offline scrub needs
    // a stopped node, and a local backup does not copy segments held only in the object store.
    // The chart's pods are compatible with Pod Security `restricted`, but the chart labels no
    // namespace, so it does not enforce it (docs/operations/kubernetes.md, production
    // prerequisites).
    (
        "docs/operations/production-deployment.md",
        PRODUCTION_DEPLOYMENT,
        &[
            "rotate to `kid = 2`",
            "enforces **kubernetes pod security standards",
        ],
    ),
    (
        "docs/operations/maintenance-and-compaction.md",
        include_str!("../docs/operations/maintenance-and-compaction.md"),
        &["offline scrub against a local data directory"],
    ),
    (
        "docs/operations/backup-restore-pitr.md",
        include_str!("../docs/operations/backup-restore-pitr.md"),
        &["**every durable store**"],
    ),
    // recognized time `PARTITION BY` expressions split rows into time partitions on
    // flush and on compaction (src/storage/custom_tables.rs, `parse_time_partition_spec`).
    (
        "docs/operations/clickhouse-tuning.md",
        CLICKHOUSE_TUNING,
        &["physical clickhouse partitions are not created"],
    ),
    (
        "docs/MIGRATION_CLICKHOUSE.md",
        MIGRATION_CLICKHOUSE,
        &["metadata-only ddl note: `partition by`"],
    ),
    // the default `full` build compiles C (ring, zstd-sys).
    ("mkdocs.yml", MKDOCS_YML, &["pure-rust"]),
    // query COUNT(DISTINCT) keeps an exact key set on every plan; only UNIQ is HLL.
    (
        "docs/benchmarks/real-world-benchmarks.md",
        include_str!("../docs/benchmarks/real-world-benchmarks.md"),
        &["hll++ + ddsketch", "hll + p95", "hll++ + p95"],
    ),
    (
        "docs/architecture/research-lineage-1920-2026.md",
        LINEAGE,
        &["`count(distinct)`/`uniq`"],
    ),
];

#[test]
fn retired_doc_claims_stay_retired() {
    for (page, text, phrases) in RETIRED_DOC_CLAIMS {
        let lower = text.to_lowercase();
        for phrase in *phrases {
            if let Some((n, line)) = lower
                .lines()
                .enumerate()
                .find(|(_, line)| line.contains(phrase))
            {
                panic!("{page}:{}: retired claim `{phrase}` is back: {line}", n + 1);
            }
        }
    }
}

/// The statements that replace the retired claims above must stay.
#[test]
fn doc_replacements_state_the_real_behavior() {
    let title = LINEAGE.lines().next().unwrap_or_default();
    assert!(
        title.starts_with("# ") && title.contains("1948"),
        "research lineage: the title must give the 1948 start its body uses: {title}"
    );
    assert!(
        LINEAGE.contains("Historical design note"),
        "research lineage: the page must say it is a historical design note"
    );

    assert!(
        MEMORY_AND_STORAGE.contains("`rotate_encryption_key(new_kid, new_key)` is a Rust API")
            && MEMORY_AND_STORAGE.contains("the flag takes the variable's name, not the key"),
        "MEMORY_AND_STORAGE.md must call rotate_encryption_key a Rust API and say that \
         --kms-key-env takes a variable name"
    );

    // These GET routes reject every non-admin role (src/server/routes.rs, the RBAC gate that
    // allows only RLS-enforced SQL routes for other roles).
    let modalities = include_str!("../docs/MODALITIES_VOICE_ROBOTICS.md");
    for route in [
        "GET /api/v1/voice/analyze/",
        "GET /api/v1/media/tracks/<id>/slice",
        "GET /api/v1/multimodal/sync/",
    ] {
        let line = modalities
            .lines()
            .find(|l| l.contains(route))
            .unwrap_or_else(|| panic!("MODALITIES_VOICE_ROBOTICS.md: no line names `{route}`"));
        assert!(
            line.to_lowercase().contains("admin only"),
            "MODALITIES_VOICE_ROBOTICS.md: `{route}` is admin only: {line}"
        );
    }

    // the protocols page has a CI-run psql example, so the interface runner must list it.
    let zero_sdk = include_str!("../docs/ZERO_SDK_QUICKSTART.md");
    let runner = include_str!("../scripts/check_interface_docs.py");
    assert!(
        zero_sdk.contains("<!-- test pg -->") && runner.contains("\"ZERO_SDK_QUICKSTART.md\""),
        "docs/ZERO_SDK_QUICKSTART.md must keep its `test pg` example and stay in PAGES of \
         scripts/check_interface_docs.py"
    );

    // the deployment guide links the two-stage rotation instead of a one-step switch.
    assert!(
        PRODUCTION_DEPLOYMENT.contains("key-management.md#rotate-a-static-ring-in-two-stages"),
        "docs/operations/production-deployment.md must link the two-stage KeyRing rotation"
    );

    // the in-RAM BM25 cap, the vector route, the MCP autocomplete arguments and the
    // one-writer rule for stateless state objects.
    for needle in [
        "250,000",
        "/api/v1/vectors/search",
        "reference/mcp.md",
        "`mode`",
    ] {
        assert!(
            SEARCH_AND_INDEXING.contains(needle),
            "docs/SEARCH_AND_INDEXING.md must state `{needle}`"
        );
    }
    for needle in [
        "deployment-modes.md#limits",
        "one writer pod per stateless prefix",
    ] {
        assert!(
            ENGINE_INTERNALS.contains(needle),
            "docs/architecture/engine-internals.md must state `{needle}`"
        );
    }

    // recognized time `PARTITION BY` expressions split rows on flush and on compaction.
    for (page, text) in [
        ("docs/operations/clickhouse-tuning.md", CLICKHOUSE_TUNING),
        (
            "docs/reference/table-engines.md",
            include_str!("../docs/reference/table-engines.md"),
        ),
    ] {
        let row = text
            .lines()
            .find(|l| l.starts_with("| `PARTITION BY` |"))
            .unwrap_or_else(|| panic!("{page}: no `PARTITION BY` row"));
        assert!(
            row.contains("flush") && row.contains("compaction"),
            "{page}: `PARTITION BY` splits rows on flush and on compaction: {row}"
        );
    }
    // the application-specific runbook is marked as internal and unpublished.
    let runbook = include_str!("../docs/ops/production-cutover-runbook.md");
    assert!(
        runbook
            .lines()
            .take(5)
            .any(|l| l.contains("Internal, not published")),
        "docs/ops/production-cutover-runbook.md must open with the internal-only note"
    );

    // `POST /api/v1/blobs` uploads are standalone, so user erasure never removes them.
    let blobs = include_str!("../docs/interfaces/http-rest-api.md")
        .lines()
        .find(|l| l.starts_with("| `POST` | `/api/v1/blobs` | `can_write` |"))
        .expect("docs/interfaces/http-rest-api.md: no `POST /api/v1/blobs` row");
    assert!(
        blobs.contains("standalone upload") && blobs.contains("`DELETE USER`"),
        "docs/interfaces/http-rest-api.md: say that `DELETE USER` does not erase blobs: {blobs}"
    );
    assert!(
        include_str!("../docs/sql/statements-maintenance.md")
            .contains("**Blob uploads and user erasure.**"),
        "docs/sql/statements-maintenance.md must say that blob uploads are standalone"
    );

    // the key lifecycle notes state the positional promotion and its warning.
    let ddl = include_str!("../docs/sql/statements-ddl.md");
    for needle in [
        "Bare (unnamed) keys are named by position",
        "CLI binding moved from role '<old>' to role '<new>'",
        "explicit `role:key` line",
    ] {
        assert!(
            ddl.contains(needle),
            "docs/sql/statements-ddl.md must state `{needle}`"
        );
    }
}

/// The deployment guide must not print usable KeyRing keys. A user who copies one would
/// encrypt data under a key published in this repository.
#[test]
fn production_deployment_shows_no_usable_keyring_key() {
    let hex_key = regex::Regex::new(r#""\d+"\s*:\s*"[0-9a-fA-F]{64}""#).unwrap();
    for (n, line) in PRODUCTION_DEPLOYMENT.lines().enumerate() {
        assert!(
            !hex_key.is_match(line),
            "docs/operations/production-deployment.md:{}: a usable 64-hex KeyRing key; \
             use a placeholder and `openssl rand -hex 32`: {line}",
            n + 1
        );
    }
    // A fenced KeyRing spec must be rejected by the parser, as in the raw Secret example.
    let mut block: Option<Vec<&str>> = None;
    for line in PRODUCTION_DEPLOYMENT.lines() {
        if line.trim_start().starts_with("```") {
            match block.take() {
                Some(body) => {
                    let spec = body.join("\n");
                    assert!(
                        !spec.contains("active_kid") || KeyRing::parse_spec(&spec).is_err(),
                        "docs/operations/production-deployment.md: this KeyRing spec \
                         parses as a usable key ring:\n{spec}"
                    );
                }
                None => block = Some(Vec::new()),
            }
        } else if let Some(body) = block.as_mut() {
            body.push(line);
        }
    }
}

/// `--api-key "$KEY"` puts the key in the process list and shell history. The CLI reads
/// `TRAJECTDB_API_KEY` or `--api-key-file` instead (`resolve_cli_api_key` in
/// src/bin/trajectdb.rs), so no page may pass a key value on the command line.
#[test]
fn docs_never_pass_an_api_key_value_on_the_command_line() {
    let on_argv = regex::Regex::new(r#"--api-key[ =]["$]"#).unwrap();
    let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("docs")];
    let mut pages = 0usize;
    while let Some(dir) = dirs.pop() {
        let entries = std::fs::read_dir(&dir).expect("read a directory under docs/");
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|ext| ext == "md") {
                pages += 1;
                let text = std::fs::read_to_string(&path).unwrap();
                for (n, line) in text.lines().enumerate() {
                    assert!(
                        !on_argv.is_match(line),
                        "{}:{}: pass the key through TRAJECTDB_API_KEY or --api-key-file, not \
                         --api-key: {line}",
                        path.display(),
                        n + 1
                    );
                }
            }
        }
    }
    assert!(pages > 50, "found only {pages} pages under docs/");
}

/// The sentences after the bold lead of a `> ` warning line.
fn warning_sentences(line: &str) -> Vec<&str> {
    let body = line.trim_start_matches('>').trim();
    let body = match body.strip_prefix("**") {
        Some(rest) => rest.split_once("**").map_or(rest, |(_, after)| after),
        None => body,
    };
    let sentences = body.split(". ").map(str::trim);
    sentences.filter(|s| !s.is_empty()).collect()
}

/// The retention warning is repeated on the migration overview and the tuning page.
/// Each sentence must say it is about TTL, and the overview's caveat cell must say that TTL
/// tiering and rollup rules are rejected.
#[test]
fn clickhouse_ttl_warnings_name_ttl_in_every_sentence() {
    let overview = MIGRATION_CLICKHOUSE
        .lines()
        .find(|l| l.starts_with("> **Check retention"))
        .expect("docs/MIGRATION_CLICKHOUSE.md: no retention warning");
    let tuning = CLICKHOUSE_TUNING
        .lines()
        .skip_while(|l| *l != "## Test retention before compaction")
        .find(|l| l.starts_with("> "))
        .expect("docs/operations/clickhouse-tuning.md: no retention warning");
    for (page, line) in [
        ("docs/MIGRATION_CLICKHOUSE.md", overview),
        ("docs/operations/clickhouse-tuning.md", tuning),
    ] {
        let sentences = warning_sentences(line);
        assert!(
            sentences.len() >= 3,
            "{page}: expected the three-sentence retention warning: {line}"
        );
        for sentence in sentences {
            assert!(
                sentence.contains("TTL"),
                "{page}: this retention sentence does not say it is about TTL: {sentence}"
            );
        }
    }
    let caveat = MIGRATION_CLICKHOUSE
        .lines()
        .find(|l| l.contains("SQL `ASOF [LEFT] JOIN`"))
        .expect("docs/MIGRATION_CLICKHOUSE.md: no caveat cell naming `ASOF [LEFT] JOIN`");
    assert!(
        caveat.contains("`TTL`") && caveat.contains("rejected"),
        "docs/MIGRATION_CLICKHOUSE.md: the caveat cell must say TTL tiering and rollup rules are \
         rejected: {caveat}"
    );
}

/// The SearchBench V3 artifact records no source version, only a historical run from
/// an unrecorded earlier commit. Each docs line that repeats its 57/57 shared-subset count must
/// say so, and the line that links the artifact must not give it a release version. README.md
/// is left out until the owner's edit lands.
#[test]
fn searchbench_v3_counts_carry_build_note() {
    const ARTIFACT: &str = "benchmarks/searchbench/gcp_1b_gcs_v3_c4a_standard_16.json";
    let pages = [
        (
            "docs/benchmarks/results-summary.md",
            include_str!("../docs/benchmarks/results-summary.md"),
        ),
        (
            "docs/benchmarks/grand-slam-scorecards.md",
            include_str!("../docs/benchmarks/grand-slam-scorecards.md"),
        ),
        (
            "docs/guides/vector-and-hybrid-search.md",
            include_str!("../docs/guides/vector-and-hybrid-search.md"),
        ),
    ];
    let mut counts = 0;
    for (page, text) in pages {
        for (n, line) in text.lines().enumerate() {
            if line.contains("57/57") || line.contains("57 / 57") {
                counts += 1;
                assert!(
                    line.contains("unrecorded earlier commit"),
                    "{page}:{}: the SearchBench 57/57 count needs its build note: {line}",
                    n + 1
                );
            }
            if line.contains(ARTIFACT) {
                assert!(
                    !line.contains("v1.12.0"),
                    "{page}:{}: {ARTIFACT} records no source version: {line}",
                    n + 1
                );
            }
        }
    }
    assert!(
        counts >= 3,
        "expected the SearchBench 57/57 count on all three pages, found {counts} lines"
    );
}
