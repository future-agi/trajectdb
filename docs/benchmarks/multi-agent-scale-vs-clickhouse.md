# TrajectDB vs ClickHouse: Multi-Agent Telemetry Workload

> **Anonymized, Publicly Reproducible Benchmark Report** — No customer data, no PII, no proprietary hostnames or cloud identifiers. A reproducible open-schema multi-agent telemetry workload spanning **5 AI agent domains**, **4-level multi-tenancy** (`16` Orgs → `48` Workspaces → `64` Customers → `100` Projects) and **20 Monster Traces**. Measured figures are tabulated; the report's linear projections are only described, in the scaling and TCO sections.

This suite runs a synthetic multi-agent telemetry workload against TrajectDB and ClickHouse on the same virtual machine. The harness is in [`benchmarks/prod_200x_suite/`](https://github.com/future-agi/trajectdb/tree/main/benchmarks/prod_200x_suite).

`gen_200x_dataset.py` generates spans, evaluation scores and ground truth. `clickhouse_200x_setup.py` loads ClickHouse. `bench_200x_vs_clickhouse.py` runs the queries, checks each result and writes the JSON report.

Every figure on this page comes from one committed report, [gcp_1m_hot_n2d_standard_32.json](https://github.com/future-agi/trajectdb/blob/main/benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json). Names in code font are keys in that file.

---

## 1. Executive Summary {#results}

Both engines ingested the exact same `16` compressed `.jsonl.zst` span files (`1,000,000` spans) plus `200,000` evaluation score rows (`2.76 GB` of raw JSON in total) on identical hardware (GCP n2d-standard-32: `32` vCPU AMD EPYC 7B13, `125` GiB RAM, Local SSD). ClickHouse was tuned with `ZSTD(3)` compression, `bloom_filter`, `tokenbf_v1`, and `minmax` skip indexes, followed by `OPTIMIZE TABLE ... FINAL`. The report records neither engine version and has no object-store target results.

| Engine | Ground-Truth Parity | First Run P50 / P95 | Warm P50 / P95 | Stored Size | Compression vs Raw | 32-Worker Stress (`Cat D`) | Query Errors / Peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| **TrajectDB Hot SSD** (`traject_hot`) | **24/24** | **`7.14` / `22.14 ms`** | **`2.88` / `7.23 ms`** | `3.315 GB` | `0.83x` | Not run | `0` / not sampled |
| **ClickHouse Hot SSD** (`ch_hot`, tuned ZSTD) | **24/24** | `12.96` / `64.48 ms` | `13.44` / `39.79 ms` | **`0.117 GB`** | **`23.65x`** | Not run | `0` / `4,786.11 MiB` |

### Key Verified Findings

- **First-run latency:** TrajectDB first-run P50 `7.14 ms` and P95 `22.14 ms`, against ClickHouse `12.96 ms` and `64.48 ms`. First-run means are `9.62 ms` and `19.54 ms` (`summary_latency`).
- **Warm latency:** TrajectDB warm P50 `2.88 ms` and warm mean `3.5 ms`, against ClickHouse `13.44 ms` and `17.0 ms`. The TrajectDB warm median is lower on all 24 queries.
- **Rare full-text needles (`A5` / `A6`):** TrajectDB's first runs took `13.02 ms` and `3.48 ms`, scanning `10` and `8` segments and pruning `9` and `11` (`segments_scanned`, `segments_pruned`). ClickHouse took `74.6 ms` and `70.42 ms` and read all `1,000,000` rows for each (`rows_read`).
- **Per-query first runs:** TrajectDB is faster on twenty-one of the 24 queries. ClickHouse is faster on `A1`, `B1` and `B4`.
- **Storage on compact synthetic payloads:** ClickHouse stored `0.117 GB` (`23.65x`). TrajectDB stored `3.315 GB` (`0.83x`), more than the raw JSON. See [Limits](#limits).
- **SQL result cache bypassed:** TrajectDB queries carry per-query SQL nonces (`uncached`) and the TrajectDB cache-hit delta is `0`. See the cache row in [run metadata](#metadata) for what that `0` does and does not prove.

### Run Detail

Each latency summarizes all queries of one target (`summary_latency`). The report stores the first execution of each query under `cold_*` keys. No cache drop ran, so this page calls it the first run, not a cold-cache trial. Warm figures summarize the repeated executions of each query (`warm_runs_ms`).

| Metric | TrajectDB (`traject_hot`) | ClickHouse (`ch_hot`) |
| --- | --- | --- |
| Ground-truth checks passed (`parity_passed` of `parity_total`) | 24 of 24 | 24 of 24 |
| First run P50 / P95 | 7.14 / 22.14 ms | 12.96 / 64.48 ms |
| First run mean | 9.62 ms | 19.54 ms |
| Warm P50 / P95 | 2.88 / 7.23 ms | 13.44 / 39.79 ms |
| Warm mean | 3.5 ms | 17.0 ms |
| Stored size and ratio to raw (`stored_gb`, `compression_ratio`) | 3.315 GB (0.83x) | 0.117 GB (23.65x) |
| Storage source (`storage_sources`) | `bulk-convert` report `compressed_bytes` | `system.parts` active parts `bytes_on_disk` |
| Load time (`ingest_elapsed_secs`) | 153.648 s, offline `bulk-convert` | 12.212 s, `spans_hot` INSERT and `OPTIMIZE ... FINAL` |
| Peak RSS (`peak_rss_mib`) | Not captured (0.0, no nodes sampled) | 4,786.11 MiB |
| Concurrency stress (`cat_d_stress`) | Not run | Not run |

The checker in `bench_200x_vs_clickhouse.py` requires exact counts and token sums. It compares floating-point sums, averages and sketch quantiles within relative or absolute tolerances, so a pass is not bit-for-bit equality. The pairwise comparison of the two engines recorded no mismatches (`pairwise_parity`).

The two load times measure different work, so no ratio is given. The TrajectDB time is the whole offline conversion, which also converts the scores when they are supplied. It runs offline through in-process shard writers with a buffered WAL, not through an ingest endpoint, so it does not measure ingest. The ClickHouse time covers the `spans_hot` load and its `OPTIMIZE` only. The `scores_hot` load is not timed.

---

## 2. Dataset & Multi-Agent Workload Design

| Dimension | Specification |
| :--- | :--- |
| **Total Spans** | `1,000,000` spans across `16` `.jsonl.zst` partitions (`2,674.6` avg raw bytes/span, compact payloads) |
| **Total Evaluation Scores** | `200,000` mutable eval scores across `8` evaluation rubrics |
| **Total Raw JSON** | `2.76 GB` of spans and scores (`raw_gb`) |
| **4-Level Multi-Tenant Hierarchy** | `16` Orgs → `48` Workspaces → `64` Customers → `100` Projects (simultaneous 4-level filters + zero-leak gate) |
| **Domain 1 — Mega-Elephant LLM / RAG** | LLM and retrieval spans with prompt/context payloads, shrunk by `--compact-payloads` in this run |
| **Domain 2 — Coding Agents** | `code.repo`, `code.lang`, test pass/fail, segfault stack traces, files-changed attributes |
| **Domain 3 — Robotics / Embodied VLA** | Joint torque `Nm`, battery level, LiDAR latency, safety emergency stops, fleet IDs |
| **Domain 4 — Voice / Multimodal** | TTFA latency, WER, barge-in detection, audio codecs, deployment regions |
| **Domain 5 — 20 Monster Traces** | `20` deep agent traces. At this scale the largest holds `24,175` spans (`B1` parity note) |
| **Time Window & Seed** | Spans from 2026-11-01 to 2026-11-30, seed `20261203` |
| **Testbed Hardware** | GCP n2d-standard-32 (`32` vCPU AMD EPYC 7B13, `125` GiB RAM, Local SSD) |

### Run Metadata {#metadata}

Recorded in [gcp_1m_hot_n2d_standard_32.json](https://github.com/future-agi/trajectdb/blob/main/benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json):

| Field | Value |
| --- | --- |
| Report time | 2026-12-13T15:01:38Z (`generated_at_utc`) |
| Hardware | GCP n2d-standard-32 (32 vCPU AMD EPYC 7B13, 125 GiB RAM, Local SSD) (`hardware_spec`) |
| Dataset | 1,000,000 spans and 200,000 evaluation scores in 4 shards, compact payloads, seed 20261203 (`dataset_meta`) |
| Raw size | 2.76 GB of JSON (`raw_gb`) |
| Tenancy | 16 orgs, 48 workspaces, 64 customers and 100 projects, plus 20 monster traces (`hierarchy_counts`, `monster_trace_count`) |
| Targets | TrajectDB on local SSD (`traject_hot`) and ClickHouse on local SSD (`ch_hot`). The report has no object-store target results. |
| Engine versions | Not recorded in the report |
| SQL result cache | TrajectDB queries carry per-query SQL nonces (`uncached`), and the TrajectDB cache-hit delta is 0 (`total_cache_hits_delta`). The harness collector that read it also returned 0 when topology or `/metrics` could not be read, so the 0 does not by itself prove the counters were read; the harness now aborts an uncached run when any coordinator or shard-replica counter is unreadable. The harness adds no nonces to ClickHouse queries, and the report records no ClickHouse hit count (`query_cache_hits_delta` is null). |
| OS page cache | Not dropped on either target (`caches_dropped` is empty) |

---

## 3. Full 24-Query Head-to-Head Results (Categories A, B, C)

No cache drop ran on either target (`caches_dropped` is empty), so the first execution of each query is reported as the first run (`cold_ms`). Warm timings report the median of 3 consecutive executions (`warm_median_ms`). Every query on both targets is verified against deterministic ground truth computed from the source `.jsonl.zst` files.

Query names are fixed in the harness and describe the full-size workload. At this scale the largest monster trace holds `24,175` spans and the score table holds `200,000` rows.

| ID | Query Description | TrajectDB Hot (First Run / Warm) | ClickHouse Hot (First Run / Warm) | Parity (2/2) |
|---|---|---:|---:|:---:|
| `A1` | 4-Level Tenant: Coding Rust Failing Tests | `50.95 / 3.04 ms` | **`26.71`** / `23.03 ms` | **PASS** |
| `A2` | 4-Level Tenant: Robotics Safety Stop & Torque > 85 Nm | **`12.47 / 1.99 ms`** | `12.82 / 13.13 ms` | **PASS** |
| `A3` | 4-Level Tenant: Voice Barge-In & TTFA > 500ms | **`6.76 / 1.72 ms`** | `13.09 / 11.48 ms` | **PASS** |
| `A4` | 4-Level Tenant: Mega-Elephant High-Cost Anthropic LLM | **`4.47 / 1.41 ms`** | `19.88 / 22.55 ms` | **PASS** |
| `A5` | Rare 0.002% Fulltext Needle 1 (Robotics Emergency) | **`13.02 / 1.75 ms`** | `74.6 / 41.37 ms` | **PASS** |
| `A6` | Rare 0.002% Fulltext Needle 2 (Coding Segfault) | **`3.48 / 1.57 ms`** | `70.42 / 46.37 ms` | **PASS** |
| `A7` | Rare 0.002% Attribute Value Search (`ANY_ATTR_CONTAINS`) | **`3.92 / 1.27 ms`** | `23.16 / 22.69 ms` | **PASS** |
| `A8` | Cross-Org/Workspace/Customer Zero-Leak Isolation Gate | **`3.45 / 1.05 ms`** | `8.94 / 3.34 ms` | **PASS** |
| `B1` | 250k-Span Ultra-Monster Full KPI + P50/P95/P99 Rollup | `8.47` / **`2.88 ms`** | **`7.88`** / `8.0 ms` | **PASS** |
| `B2` | 250k-Span Ultra-Monster `GROUP BY observation_type` | **`4.41 / 2.87 ms`** | `7.02 / 7.32 ms` | **PASS** |
| `B3` | 250k-Span Ultra-Monster Parent-Child Agent Graph Self-JOIN | **`10.17 / 4.48 ms`** | `14.95 / 15.65 ms` | **PASS** |
| `B4` | 250k-Span Ultra-Monster Top-50 Slowest Spans | `8.63` / **`3.64 ms`** | **`7.41`** / `7.16 ms` | **PASS** |
| `B5` | 250k-Span Ultra-Monster Minute Needle Attribute | **`2.22 / 1.63 ms`** | `12.09 / 12.84 ms` | **PASS** |
| `B6` | `TRAJECTORY` Pattern Match across 20 Monster Traces (Native vs Multi-CTE) | **`23.46 / 10.2 ms`** | `30.84 / 30.82 ms` | **PASS** |
| `B7` | Cross-Monster-Trace Leaderboard (All 20 Traces / 2M Spans) | **`7.52 / 5.35 ms`** | `11.29 / 13.74 ms` | **PASS** |
| `B8` | 250k-Span Ultra-Monster #2 (Robotics) Safety & Torque by Model | **`3.44 / 2.34 ms`** | `19.97 / 18.06 ms` | **PASS** |
| `C1` | Coding Fleet: Failure Rates by `(code.repo, code.lang)` | **`13.5 / 5.32 ms`** | `21.92 / 24.88 ms` | **PASS** |
| `C2` | Robotics Fleet: Safety, Torque, Battery & LiDAR by `(fleet_id, model)` | **`14.63 / 7.33 ms`** | `23.53 / 26.16 ms` | **PASS** |
| `C3` | Voice Fleet: TTFA P95, WER & Barge-In by `(audio.codec, deploy.region)` | **`9.93 / 6.19 ms`** | `24.07 / 23.4 ms` | **PASS** |
| `C4` | Mega-Elephant: Hourly Dashboard Timeseries (720 hours) | **`9.17 / 5.24 ms`** | `11.94 / 10.61 ms` | **PASS** |
| `C5` | Eval Scores Point Lookup on 250k-Span Ultra-Monster Trace | **`4.03 / 1.28 ms`** | `6.1 / 5.57 ms` | **PASS** |
| `C6` | Eval Scores Fleet Pass-Rate by Eval Name (2M Scores) | **`1.47 / 1.24 ms`** | `4.83 / 4.55 ms` | **PASS** |
| `C7` | Users Top-50 Rollup on Mega-Elephant Customer | **`5.24 / 3.52 ms`** | `7.17 / 7.42 ms` | **PASS** |
| `C8` | Sessions Top-50 Rollup on Mega-Elephant Customer | **`5.98 / 6.67 ms`** | `8.45 / 7.98 ms` | **PASS** |

*Scoreboard: TrajectDB first run faster on **twenty-one of 24** queries (ClickHouse faster on `A1`, `B1` and `B4`); TrajectDB warm median faster on **24/24**; ground-truth checks **24/24** on each target; pairwise comparison **24/24** with no mismatches (`pairwise_parity`).*

---

## 4. Category D — 32-Worker Concurrent Multi-Tenant Stress

Not run in this report: `cat_d_stress` is null for both targets. The harness runs this phase unless `--skip-stress` is set, with the worker and query counts taken from `--stress-workers` and `--stress-queries`.

---

## 5. Linear Scaling Over Data Volume

| Scale Tier | Status | Spans | Logical Raw JSON | TrajectDB Hot SSD | ClickHouse Hot SSD | Notes |
|---|---|---:|---:|---:|---:|---|
| **This run** | **Measured** | `1,000,000` | `2.76 GB` | `3.315 GB` *(0.83x)* | `0.117 GB` *(23.65x)* | `4` shards, `20` monster traces, compact payloads |

The report's `linear_scaling_curve` also lists `1x` and `20x` rows and linear projections to 10 TB, 100 TB and 1 PB of raw JSON. The `1x` and `20x` rows are fixed reference values in the harness, not results of this run, and the projections only multiply the measured `0.83x` ratio, so they are not tabulated here.

---

## 6. Transparent Monthly Cloud TCO Model

*Pricing assumptions recorded in the report (`pricing_model`): Standard Object Storage `$0.02/GB-mo`, SSD Persistent Disk `$0.17/GB-mo`, compute `$30.84/vCPU-mo` + `$4.13/GiB-RAM-mo`.*

| Scale Tier | Status | TrajectDB Hot SSD Storage | ClickHouse Hot SSD Storage |
|---|---|---:|---:|
| **This run** | **Measured** | `$0.56` per month | `$0.02` per month |

The report's `tco_projections` add compute estimates and linear projections. They are not tabulated here. The compute estimate scales each engine's RAM with its measured peak RSS, and TrajectDB's peak RSS was not sampled (`0.0`), so the TrajectDB compute figures fall back to a fixed allowance per vCPU while ClickHouse's scale with its measured `4,786.11 MiB`. The first tier is also labelled `10.34M Spans (Measured 200x)` although this run has `1,000,000` spans, the TrajectDB object-store rows reuse the `bulk-convert` size, and the ClickHouse object-store rows are null because no object-store target ran.

---

## 7. Architectural Comparison: TrajectDB vs Langfuse-on-ClickHouse

Modern LLM observability platforms such as **Langfuse (v3/v4)** use ClickHouse (`ReplacingMergeTree` tables for `traces`, `observations`, and `scores`, sorted by `(project_id, timestamp, ...)`) fronted by **five separate runtime tiers**:

1. **Web API** → drops raw ingestion batches into **S3/GCS Object Storage** and enqueues references in **Redis/Valkey (BullMQ)**.
2. **Async Worker fleet (Node.js)** → drains Redis, re-reads S3 batches, denormalizes, and writes batches into **ClickHouse**.
3. **ClickHouse + Keeper/ZooKeeper** → runs continuous background `ReplacingMergeTree` merges for updates, stores full un-deduplicated multi-turn conversation prefixes in every span, and serves `FINAL`/deduplicated analytical queries.
4. **S3/GCS Raw Event + Multimodal Store** → holds raw ingestion staging batches & media payloads separately from ClickHouse.
5. **PostgreSQL** → transactional metadata (orgs, projects, prompts, eval configs).

TrajectDB accepts ingestion directly into its storage engine, without a separate queue or worker fleet, and clustered deployments use TrajectDB's own Raft control plane in place of Keeper. The end-to-end savings table that earlier revisions placed here was projected from runs without a committed report, so it is not reproduced. Size each stack from your own measurements.

---

## 8. Earlier Runs Not Cited on This Page {#not-archived}

Earlier revisions of this page reported a larger multi-agent run of about ten million spans, an object-store run of one billion spans, concurrency stress results, cost projections and component microbenchmarks. Their figures were removed from this page, whose figures all come from the report above. Except for the one-billion-span run, no raw report for those runs is committed under `benchmarks/`; re-run the workload and commit its JSON report before citing them again. The one-billion-span run's raw report is `benchmarks/raw/agy/report_1b_cold_gcs.json`. Its throughput field, `build_spans_per_sec`, is an offline segment-build rate, not an ingest rate: `examples/bench_1b_spans.rs` generates the spans in process, writes each `.tseg` with `ColumnarSegment::write_without_fst` and uploads it straight to object storage, so no ingest endpoint or WAL is in the timed loop. This page therefore reports no figure from it. The runs, and how to repeat them, were:

| Earlier section | What it measured | How to re-run |
| --- | --- | --- |
| Executive summary object-store rows and 3B | Stateless object-store targets with a persistent NVMe cache ring, and zero-reconversion reads of legacy segments, on the larger dataset | This harness with the `traject_cold` and `ch_cold` targets |
| 8 | 1B-span stateless object-storage scale run | `examples/bench_1b_spans.rs` |
| 9A and 9B | `.tivf` RaBitQ vector engine and embedded `.tdb` files | No example in the repository |
| 9C | RLVR / GRPO `MerkleRolloutForest` rollouts | `examples/bench_rlvr_merkle_forest.rs` |
| 9D | TrajectDB Edge against SQLite in WAL mode | `examples/bench_edge_vs_sqlite.rs` |
| 9E | Lock-free streaming ingest with concurrent readers | `examples/bench_streaming_ingest.rs` |
| 9F | ClickBench and TPC-H against DuckDB | `benchmarks/clickbench/run_clickbench.py`, `benchmarks/tpch/run_tpch.py`. Committed same-VM reports are on the [ClickBench](clickbench.md) and [TPC-H](tpch.md) pages |
| 9G | 1M-vector multi-tenant ANN | `examples/bench_ann_1m.rs`. A committed ANN report is on the [ANN](ann.md) page |
| 9H | Merkle-DAG algebra and unified analytics operators | `examples/bench_dag_algebra.rs`, `examples/bench_analytics_suite.rs` |
| 9K | Encryption suites, learned PGM index and edge sync | `examples/bench_encryption_overhead.rs`, `examples/bench_learned_index.rs` |
| 9L | Post-quantum key exchange, DLPack feeder, robotics/LiDAR/audio, compaction DAG, flight recorder, copy-on-write branching and streaming alerts | `examples/bench_post_quantum.rs`, `examples/bench_dlpack_feeder.rs`, `examples/bench_robotics_lidar_audio.rs`, `examples/bench_compaction_dag.rs`, `examples/bench_flight_recorder.rs`, `examples/bench_cow_branching.rs`, `examples/bench_streaming_alerts.rs` |
| 9M | ML-DSA and PQ TLS, Flight SQL and Iceberg, video GOP and 4D spatial, PER/GRPO streaming | `examples/bench_v110_mldsa_pq_tls.rs`, `examples/bench_v110_flight_iceberg.rs`, `examples/bench_v110_video_spatial_4d.rs`, `examples/bench_v110_per_grpo_stream.rs` |
| 9N | SIMD codecs, distributed shuffle and spill, streaming MVs and Kafka, lakehouse federation | `examples/bench_v111_moat_vs_clickhouse_duckdb.rs`, `examples/bench_v111_dist_shuffle_spill.rs`, `examples/bench_v111_streaming_mv_cdc.rs`, `examples/bench_v111_external_lake_federation.rs` |
| 9O | Default SQL hot path and `ORDER BY` sort-on-compact | `examples/bench_v112_sql_hotpath.rs` |
| 9I and 9J | Stateless object-store proof without NVMe cache, and seekable dictionary frame A/B | No example in the repository |

For committed results across suites, see the [results summary](results-summary.md).

---

## 9. Full Reproducibility Commands {#reproduce}

1. Generate the dataset and ground truth with `gen_200x_dataset.py`, using the `dataset_meta` values above.
2. Load ClickHouse from the same files with `clickhouse_200x_setup.py`.
3. Convert the same files with `trajectdb bulk-convert`, keep its JSON report and start TrajectDB on the converted data.
4. Run `bench_200x_vs_clickhouse.py`. Pass `--traject-bulk-report` and `--ch-load-stats` so the report records stored sizes and load times for both engines.
5. Commit the JSON report, with its load-stats and bulk-convert inputs, under `benchmarks/prod_200x_suite/results/<YYYYMMDD>/<machine>/` and link it from this page. `scripts/check_docs_site.py` checks every JSON file there against `benchmarks/schema/bench_result_v2.json`, and reports any JSON file under `results/` that is neither a report nor a known input, so the per-target `target_*.json` files the harness also writes are not committed.

Each script lists its options with `--help`. The harness clears caches only for the object-store (`*_cold`) targets, and drops the OS page cache only when `--drop-os-caches` is set. The report does not record the `bulk-convert` compression profile; the commands below use the profile from earlier revisions.

For the object-store targets, pass `--cold-restart-cmd traject_cold=<command>` and `--cold-restart-cmd ch_cold=<command>` together with `--drop-os-caches`. The harness then restarts each engine and drops the OS page cache before every cold query, and records the restart-to-ready time apart from the query time. `--public-report` is refused unless both engines of each tier recorded the same cache protocol, every cold target used that restart-and-drop protocol, every result-cache counter (the TrajectDB coordinator and shard counters, and ClickHouse `QueryCacheHits` in `system.events`) was read and shows no hits, and all targets ran from one host with no more than an hour between one target's end and the next one's start. A restart counts only when every engine process then reports an `uptime()` shorter than the time since its restart command started. The harness drops its own host's page cache, so that drop and the one-host check count only when every engine endpoint is a loopback address (for TrajectDB, every shard endpoint in the topology and every `--traject-extra-metrics-urls` entry); for an engine on another host the drop is recorded as unknown and the session is not published. `report_200x.json` records these checks as `public_report_blockers`, and a report whose list is not empty fails the results schema and is refused by `scripts/generate_brand_assets.py`. Pass `--traject-binary` and `--traject-build-profile` so the report's `provenance` block records the binary's sha256 and build profile. `clickhouse_200x_setup.py` waits after `OPTIMIZE ... FINAL` until the merged-away parts are removed (`old_parts_lifetime`) before it takes the final byte counts, and records the counts from before the wait as `storage_before_cleanup`.

The harness runs all requested targets in one session, one tier at a time: the hot tier, then the object-store tier. Within a tier the TrajectDB and ClickHouse targets take turns query by query: TrajectDB runs a query (its first try and warm tries, after its restart and cache drops for a cold target), then ClickHouse runs the same query, then TrajectDB runs the next one. Each target's concurrent stress run follows once both engines of its tier have run every query. The tiers are not mixed, because ClickHouse serves both tiers from one server: a cold query's server restart, cache-drop statements and host-wide page-cache drop would reset the hot tier's caches and the result-cache counter read around its sweep. The report records the executed `[target, query]` order as `run_sequence`, the order the targets started as `target_run_order`, and `targets_interleaved`, which is true only when every target ran in this invocation, each tier present has both engines, and the two engines alternated on the same queries. `--public-report` is also refused when `targets_interleaved` is not true, so targets merged with `--merge-target-jsons` from separate runs are not published.

<!-- illustrative -->
```bash
# 1. Generate the multi-agent + monster-trace dataset (dataset_meta values of the committed report)
python3 benchmarks/prod_200x_suite/gen_200x_dataset.py \
  --out-dir ./data_1m --total-spans 1000000 --scores-count 200000 --shards 4 \
  --seed 20261203 --compact-payloads

# 2. Convert to native TrajectDB shards and keep the conversion report
trajectdb bulk-convert \
  --input-dir ./data_1m --num-shards 4 --out-dir ./shards_4 \
  --compression-profile max_ratio --no-embeddings \
  --report-out ./reports_1m/traject_bulk_report.json

# 3. Set up & load tuned ClickHouse Hot SSD from the exact same .jsonl.zst files
python3 benchmarks/prod_200x_suite/clickhouse_200x_setup.py \
  --ch-url http://<internal-ip>:8123 --data-dir ./data_1m --modes hot --recreate

# 4. Run the 24-query parity suite against both local-SSD targets
python3 benchmarks/prod_200x_suite/bench_200x_vs_clickhouse.py \
  --ground-truth ./data_1m/ground_truth_200x.json \
  --out-dir ./reports_1m \
  --targets traject_hot,ch_hot \
  --traject-hot-url http://<coordinator>:4318 \
  --traject-bulk-report ./reports_1m/traject_bulk_report.json \
  --ch-load-stats ./data_1m/clickhouse_load_stats.json \
  --public-report ./reports_1m/public_benchmark_report.md

# 5. Re-run the 1,000,000,000-span stateless object-storage benchmark
cargo run --release --locked --example bench_1b_spans -- \
  --gcs-uri gs://<your-object-store-bucket>/scale-1b --total-spans 1000000000 --shards 8

# 6. Re-run the SQL hot-path, distributed shuffle/spill, streaming MV/Kafka & external lakehouse benchmarks
cargo run --release --locked --example bench_v112_sql_hotpath -- --rows 1000000
cargo run --release --locked --example bench_v111_moat_vs_clickhouse_duckdb
cargo run --release --locked --example bench_v111_dist_shuffle_spill
cargo run --release --locked --example bench_v111_streaming_mv_cdc
cargo run --release --locked --example bench_v111_external_lake_federation

# 7. Re-run the post-quantum, Flight SQL/Iceberg, video/4D spatial, PER/GRPO, DLPack, robotics/LiDAR/audio,
#    compaction, flight-recorder, CoW branching, alerts, encryption, ANN, PGM-Index, SQL and edge suites
cargo run --release --locked --example bench_v110_mldsa_pq_tls
cargo run --release --locked --example bench_v110_flight_iceberg
cargo run --release --locked --example bench_v110_video_spatial_4d
cargo run --release --locked --example bench_v110_per_grpo_stream
cargo run --release --locked --example bench_post_quantum
cargo run --release --locked --example bench_dlpack_feeder
cargo run --release --locked --example bench_robotics_lidar_audio
cargo run --release --locked --example bench_compaction_dag
cargo run --release --locked --example bench_flight_recorder
cargo run --release --locked --example bench_cow_branching
cargo run --release --locked --example bench_streaming_alerts
cargo run --release --locked --example bench_encryption_overhead -- --rows 1000000
cargo run --release --locked --example bench_ann_1m -- --vectors 1000000 --dim 384 --nlist 1024 --queries 200 --rabitq-bits 4
cargo run --release --locked --example bench_learned_index -- --keys 10000000 --queries 1000000 --epsilon 32
python3 benchmarks/clickbench/run_clickbench.py --trajectdb-bin ./target/release/trajectdb --rows 1000000
python3 benchmarks/tpch/run_tpch.py --trajectdb-bin ./target/release/trajectdb --sf 1.0
cargo run --release --locked --example bench_streaming_ingest
cargo run --release --locked --no-default-features --features edge --example bench_edge_vs_sqlite
node sdk/wasm/test_wasm_e2e.mjs
```

---

## Eight-camera slice benchmark {#video-slice}

`examples/bench_v110_video_spatial_4d.rs` times the in-memory `MultiCamRigIndex::slice_all_fmp4` call on synthetic `H.264`, `H.265` and `AV1` streams from eight cameras. It bypasses the engine, HTTP and disk. After timing, it parses the MP4 boxes of every clip and checks dimensions, sample counts and keyframes. No result is quoted here, because no report for this example is committed under `benchmarks/`. See [video track storage](../guides/robotics-and-multimodal.md#video-track-storage) for the memory the video store uses.

---

## DLPack transport measurements

Earlier revisions quoted DLPack feeder rates and ratios from runs in which the ring path used two threads with ring CRC32C disabled, while Arrow IPC, Parquet and NDJSON each ran serially on one thread. Those rates and ratios are withdrawn. The updated `examples/bench_dlpack_feeder.rs` times a push and a pop on one thread with the default ring CRC32C enabled, and each baseline also makes a serial round trip. Every path separately computes a digest over its decoded tensors, and the ratios use unrounded throughput in decimal GB/s. No result from the updated benchmark is committed under `benchmarks/`, so this page quotes no DLPack figures.

---

## Limits {#limits}

- The data is synthetic and uses compact payloads. Storage ratios on this data do not predict ratios on real payloads.
- This is one run on one virtual machine, with local-SSD targets only. There are no object-store, cold-cache or concurrency results.
- The report does not record either engine version.
- TrajectDB memory use was not sampled.
- The harness that produced this report hard-coded an `8-Shard` target label and an `8-shard` scaling-curve note and did not record the coordinator's shard count, so the committed report now names no shard count in its labels or scaling-curve note. `dataset_meta.shards` (4) is the generator's target shard count, not a measured topology. The harness now records the live coordinator shard count as `traject_shard_count` and builds the label and the note from it.

## Not supported {#not-supported}

This report does not establish performance at a larger scale, on object storage, under concurrent load or for a different query mix.

## Earlier static comparison charts

The earlier static ClickHouse comparison charts (`docs/assets/hero-banner.png`, `docs/assets/why-trajectdb-architecture.png`, and `docs/assets/benchmark-comparison.png`) displayed figures from earlier runs recorded under [`benchmarks/raw/agy/README.md`](https://github.com/future-agi/trajectdb/blob/main/benchmarks/raw/agy/README.md) that do not satisfy current verification rules:

- The `4.18x` cold object-storage footprint ratio (`27.31 GB` vs `114.06 GB`) compared TrajectDB against ClickHouse whole-bucket prefix bytes (including uncollected pre-merge parts) rather than active part bytes.
- The cold latencies (`22.5 ms` hot SSD, `173.6 ms` cold GCS, `20.1 ms` NVMe cache ring) are single first runs after a restart; the warm latencies (`0.24–0.25 ms` warm P50, `0.30–0.32 ms` warm P95) and 32-worker concurrent stress QPS (`3,031–3,066 QPS`) came from runs with the query result cache enabled and likely reflect result-cache hits rather than uncached execution.
- The `14.3x` monthly cloud-storage savings ratio divided ClickHouse on hot SSD (`$226` at 10 TB) by TrajectDB on object storage (`$16` at 10 TB) rather than comparing like for like; the like-for-like object-storage comparison in that chart showed `$66` (ClickHouse on GCS) against `$16` (TrajectDB on GCS), and that `$66` figure was computed from ClickHouse's whole-prefix size.
