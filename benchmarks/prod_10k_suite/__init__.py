"""TrajectDB Production 10,000-Query Distributed Benchmark & Cutover Suite.

Modules:
- common: Shared tenant-skew definitions, Zstd streaming I/O, PII redaction,
  and safe synthetic observability vocabulary.
- amplify_elephant_dataset: Deterministic petabyte-ready multi-tenant elephant-skew
  dataset amplifier streaming real staging snapshots to compressed .jsonl.zst.
- generate_10k_queries: Generates exactly 10,000 realistic FutureAGI app queries
  spanning all 12 query family groups, 4 tenant tiers, and native vs ch_compat modes.
- run_10k_distributed_benchmark: Executes all 10,000 queries against a live
  distributed TrajectDB Coordinator (:9000 Native TCP LZ4 + :8080 HTTP) with
  data-layout fitness SLO checks, EXPLAIN ANALYZE diagnostics, and telemetry.
- cutover_pipeline: Reusable 4-phase zero-downtime GCS cutoff & cutover CLI.
"""
