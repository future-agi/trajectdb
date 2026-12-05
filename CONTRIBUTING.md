# Contributing to TrajectDB

Thank you for helping build TrajectDB — the petabyte-scale Rust database for AI agent trajectories, voice/multimodal streams, cognitive memory, and RLVR/evals.

## Local Development Setup

```bash
# 1. Verify toolchain (Rust >= 1.88, edition 2024)
rustc --version

# 2. Launch 1-command seeded local demo + Web UI (:4318/ui) + PGwire (:5432)
make quickstart

# 3. Run strict Clippy, all 79+ unit/DST/fuzz/E2E tests & Python/TS/Go SDK E2E
make clippy
make test

# 4. Run multi-node S3-primary SIGKILL chaos soak & reproducible benchmarks
make chaos
make bench
make helm-lint
```

## Engineering Standards

1. **Zero-Warning Policy:** Every PR must pass `cargo clippy --locked --all-targets -- -D warnings` and `cargo test --locked --all-targets`.
2. **Fail-Closed Security:** Never accept unauthenticated network binds, plaintext TLS downgrades, or SQL/RBAC/RLS bypasses. Every security fix requires a regression test in `tests/frontier_v3_holistic_e2e.rs`.
3. **Deterministic Simulation Testing (DST):** Storage, WAL, S3 CAS, and Raft consensus changes must preserve 100% pass rate on `tests/dst_fault_injection.rs`.
4. **Minimal Audited Dependencies:** New crates require permissive licenses matching `deny.toml` and passing `cargo-audit` / `cargo-deny`.
5. **Commit Style:** Prefer Conventional Commits (`feat:`, `fix:`, `perf:`, `security:`, `docs:`, `ci:`).

## Security Disclosures

Do **not** open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md).
