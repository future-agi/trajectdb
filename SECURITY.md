# Security Policy

## Supported Versions

| Version | Security Support |
| --- | --- |
| `0.3.x` | Supported |
| `< 0.3.0` | End of life — upgrade to `0.3.0+` |

## Reporting a Vulnerability

Please **do not** file public GitHub issues for security vulnerabilities.

Send an encrypted or private report to **security@trajectdb.dev** including:
1. Affected version, deployment mode (single-node, coordinator, S3-primary, PGwire, MCP), and minimal reproducer.
2. Expected vs. observed impact (auth/RBAC/RLS bypass, encryption downgrade, memory/CPU DoS, data loss).

We acknowledge reports within **24 hours**, provide a remediation plan within **72 hours**, and coordinate CVE disclosure once a fix is released.

## Security Architecture & Hardening Guarantees

- **Fail-closed networking:** Non-loopback binds (`0.0.0.0:*`) refuse to start unless **both** TLS 1.3 (`--tls-cert`/`--tls-key`) **and** API keys (`--api-keys-file`) are configured (unless explicitly overridden with `--allow-insecure-bind` for local dev).
- **Envelope KMS encryption at rest:** AES-256-GCM + HKDF-SHA256 `KeyRing` with per-envelope `kid` AAD binding, live zero-downtime key rotation, and downgrade rejection across WAL, `.tseg`, `.tsst`, and Merkle-DAG chunks.
- **Least-privilege RBAC & RLS:** Constant-time BLAKE3 key verification, RFC 7677 SCRAM-SHA-256 on PGwire, strict read-only (`analyst`/`reader`) role enforcement across REST/SQL/Arrow/Parquet/MCP, automatic revocation of removed file keys at boot, and per-tenant Row-Level Security policies.
- **Protocol defenses:** RFC 9112 HTTP request-smuggling rejection, bounded per-IP/per-key token-bucket rate limiter, server-side `Idempotency-Key` deduplication, PGwire `standard_conforming_strings = on` SQLi defense, and live per-query memory & timeout budgets.
- **Supply chain:** Minimal curated Rust dependency tree (pure-Rust crypto/WAL/storage/network + `rustls`, `arrow`, `parquet`), locked `Cargo.lock` builds (`--locked`), CI `cargo-audit` + `cargo-deny`, and signed multi-arch containers with SLSA provenance.
