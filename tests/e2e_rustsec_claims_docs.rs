//! Published supply-chain claims must say what CI checks.
//!
//! The scan covers every line of `README.md` and `docs/**/*.md`, and every `//!` module doc line
//! of `src/**/*.rs`.
//!
//! - Every scanned line that claims zero known RustSec advisories names each advisory that
//!   `deny.toml` ignores and names `fuzz/`, which the `cargo audit` / `cargo deny` scan leaves
//!   out.
//! - No scanned line claims zero CVEs: CI checks the RustSec advisories that `cargo audit` and
//!   `cargo deny` report for the root `Cargo.lock`, not CVEs.

use std::fs;
use std::path::{Path, PathBuf};

/// Wordings that claim zero of something, before the noun ("`0` RustSec", "zero CVEs"), once
/// the word "known" is dropped.
const ZERO_PREFIXES: [&str; 4] = ["0 ", "zero ", "zero-", "no "];

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Advisory ids in the `ignore` list of the `[advisories]` table of `deny.toml`. Handles plain
/// string entries and `{ id = "...", reason = "..." }` entries, on one line or several.
fn ignored_advisories() -> Vec<String> {
    let deny = fs::read_to_string(repo().join("deny.toml")).expect("read deny.toml");
    let mut ids = Vec::new();
    let mut section = "";
    let mut in_list = false;
    for line in deny.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        let entries = if in_list {
            line
        } else if line.starts_with('[') {
            section = line;
            continue;
        } else if section == "[advisories]" {
            match line.strip_prefix("ignore") {
                Some(rest) if rest.trim_start().starts_with('=') => {
                    in_list = true;
                    rest
                }
                _ => continue,
            }
        } else {
            continue;
        };
        let entries = match entries.split_once(']') {
            Some((head, _)) => {
                in_list = false;
                head
            }
            None => entries,
        };
        for part in entries.split('"') {
            if part.starts_with("RUSTSEC-") {
                ids.push(part.to_owned());
            }
        }
    }
    ids
}

/// Every file with extension `wanted` under `dir`, without following symlinks.
fn files_with_extension(dir: &Path, wanted: &str, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|err| panic!("read {}: {err}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|err| panic!("list {}: {err}", dir.display()));
        let kind = entry.file_type().unwrap();
        let path = entry.path();
        if kind.is_dir() {
            files_with_extension(&path, wanted, out);
        } else if kind.is_file() && path.extension().is_some_and(|ext| ext == wanted) {
            out.push(path);
        }
    }
}

/// True when `line` claims zero of `noun` ("`0` known RustSec", "zero CVEs", "no known ...").
/// Case, backticks, bold markers and the word "known" are ignored, and a digit or letter
/// before the claim word (as in "10 CVEs") means it is not a zero claim.
fn claims_zero(line: &str, noun: &str) -> bool {
    let text = line.replace(['`', '*'], "").to_ascii_lowercase();
    let text = text.replace(" known ", " ");
    ZERO_PREFIXES.iter().any(|prefix| {
        let phrase = format!("{prefix}{noun}");
        text.match_indices(phrase.as_str()).any(|(at, _)| {
            let before = text[..at].chars().next_back();
            !matches!(before, Some(c) if c.is_ascii_alphanumeric() || c == '.' || c == ',')
        })
    })
}

#[test]
fn zero_rustsec_claims_name_the_ignored_advisories_and_fuzz_exclusion() {
    let ignored = ignored_advisories();
    let mut docs = vec![repo().join("README.md")];
    files_with_extension(&repo().join("docs"), "md", &mut docs);
    assert!(
        docs.contains(&repo().join("docs/README.md")),
        "the scan must cover docs/README.md"
    );
    let mut sources = Vec::new();
    files_with_extension(&repo().join("src"), "rs", &mut sources);
    assert!(
        sources.contains(&repo().join("src/ffi.rs")),
        "the scan must cover src/ffi.rs"
    );
    // Markdown pages are scanned whole; Rust sources only on their `//!` module doc lines.
    let scanned = docs
        .iter()
        .map(|file| (file, false))
        .chain(sources.iter().map(|file| (file, true)));

    let mut missing = Vec::new();
    let mut cve_claims = Vec::new();
    for (file, module_docs_only) in scanned {
        let text = fs::read_to_string(file)
            .unwrap_or_else(|err| panic!("read {}: {err}", file.display()));
        let shown = file.strip_prefix(repo()).unwrap_or(file).display();
        for (index, line) in text.lines().enumerate() {
            if module_docs_only && !line.trim_start().starts_with("//!") {
                continue;
            }
            if claims_zero(line, "rustsec") {
                for id in &ignored {
                    if !line.contains(id.as_str()) {
                        missing.push(format!("{shown}:{}: does not name {id}", index + 1));
                    }
                }
                if !line.contains("fuzz/") {
                    missing.push(format!("{shown}:{}: does not name fuzz/", index + 1));
                }
            }
            if claims_zero(line, "cve") {
                cve_claims.push(format!("{shown}:{}", index + 1));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "a zero-RustSec claim must name every advisory deny.toml ignores ({ignored:?}) and the \
         fuzz/ exclusion:\n{}",
        missing.join("\n")
    );
    assert!(
        cve_claims.is_empty(),
        "no CI job checks CVEs; say what cargo audit and cargo deny check instead:\n{}",
        cve_claims.join("\n")
    );
}

#[test]
fn claim_scanner_matches_the_published_forms() {
    assert!(claims_zero("(`0` known RustSec advisories", "rustsec"));
    assert!(claims_zero("0 Known RustSec Vulnerability", "rustsec"));
    assert!(claims_zero("no known RustSec advisories", "rustsec"));
    assert!(claims_zero("binary with `0` CVEs and", "cve"));
    assert!(claims_zero("a **zero-CVE** TLS stack", "cve"));
    assert!(!claims_zero("coordinate CVE disclosure", "cve"));
    assert!(!claims_zero("it fixed 10 CVEs", "cve"));
    assert!(!claims_zero("ignores RUSTSEC-2026-0543", "rustsec"));

    // The parser must read every id that deny.toml lists, so a format change cannot empty it.
    let deny = fs::read_to_string(repo().join("deny.toml")).expect("read deny.toml");
    let listed: usize = deny
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .map(|line| line.matches("\"RUSTSEC-").count())
        .sum();
    assert_eq!(
        ignored_advisories().len(),
        listed,
        "every RUSTSEC id in deny.toml must be read as an ignored advisory"
    );
}
