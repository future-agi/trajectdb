# Contributing to TrajectDB

TrajectDB accepts contributions to the database engine, clients, documentation and deployment tools. See the [documentation tests](https://github.com/future-agi/trajectdb/blob/main/docs/project/doc-tests.md) before changing examples.

## Local Development Setup

<!-- illustrative -->
```bash
# 1. Verify toolchain (Rust >= 1.88, edition 2024)
rustc --version

# 2. Launch 1-command seeded local demo + Web UI (:4318/ui) + PGwire (:5432)
make quickstart

# 3. Run strict Clippy, the Rust test suite & Python/TS/Go SDK E2E.
#    Test binaries start many servers in one process, and the library never raises the
#    open-file limit, so give the shell at least 4,096 descriptors first if it has fewer
#    (macOS defaults to 256), for example with `ulimit -n 4096`.
make clippy
make test

# 4. Run multi-node file-store SIGKILL recovery smoke test & reproducible benchmarks
make chaos
make bench
make helm-lint
```

## Engineering Standards

1. **Zero-Warning Policy:** Every PR must pass `cargo clippy --locked --all-targets -- -D warnings` and `cargo test --locked --all-targets`. Changes to edge modules must also pass `cargo test --locked --no-default-features --features edge`; examples and test suites that need the full engine declare `required-features = ["full"]` in `Cargo.toml` so this build skips them.
2. **Fail-Closed Security:** Never accept unauthenticated network binds, plaintext TLS downgrades, or SQL/RBAC/RLS bypasses. Every security fix requires a regression test in `tests/e2e_wire_protocol_and_coordinator_parity.rs`.
3. **Deterministic Simulation Testing (DST):** Storage, WAL, S3 CAS, and Raft consensus changes must preserve 100% pass rate on `tests/dst_fault_injection.rs`.
4. **Minimal Audited Dependencies:** New crates require permissive licenses matching `deny.toml` and passing `cargo-audit` / `cargo-deny`.
5. **Commit Style:** Prefer Conventional Commits (`feat:`, `fix:`, `perf:`, `security:`, `docs:`, `ci:`).

## Security Disclosures

Do **not** open public issues for security vulnerabilities. Follow [SECURITY.md](https://github.com/future-agi/trajectdb/blob/main/SECURITY.md).
