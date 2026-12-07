"""TrajectDB 200x (10,341,400-Span) Multi-Agent & Monster-Trace Benchmark Suite.

Compares 4 deployments apples-to-apples on the exact same JSONL.ZST dataset:
  1. TrajectDB Hot SSD (8-shard distributed cluster + Coordinator)
  2. ClickHouse Hot SSD (tuned MergeTree + skip indexes)
  3. TrajectDB Cold GCS (--object-store-primary stateless GCS pods)
  4. ClickHouse Cold GCS (gcs_cold object-storage disk policy)

Security invariant: ZERO customer PII and ZERO hardcoded GCP project/bucket/hostnames.
"""
