# TrajectDB vs ClickHouse — 200x (10,341,400-Span) 4-Way Hot SSD & Cold GCS Benchmark Report

## 1. Dataset & Testbed Summary

- **Total Spans**: `10,341,400` (`~345.14 GB` logical raw JSON, `33,375` avg bytes/span)
- **Total Eval Scores**: `2,000,000` (`scores.jsonl.zst`)
- **4-Level Tenant Hierarchy**: `16` Orgs → `48` Workspaces → `64` Customers → `100` Projects
- **5 Real-World Agent Workloads**: Mega-Elephant LLM/RAG (2.5M, 10% 150–210 KiB tail), Coding Agents (2.0M), Robotics/VLA (2.5M), Voice/Multimodal (1.34M), and **20 Monster Traces (2.0M spans; 16×75k, 2×150k, 2×250k spans/trace, depth 44+)**
- **Benchmark Hardware**: `32 vCPUs (n2d-standard-32), 128 GiB RAM, Local SSD + Standard Object Storage`
- **Apples-to-Apples Parity**: Both engines ingest the **exact same `.jsonl.zst` files**; ClickHouse uses tuned MergeTree with `ZSTD(3)`, `bloom_filter`, `tokenbf_v1`, and `minmax` skip indexes + `OPTIMIZE TABLE ... FINAL`.

## 2. 4-Way Executive Summary (Hot SSD & Cold Object Storage)

| Engine | Exact Parity | Cold P50 | Cold P95 | Warm P50 | Warm P95 | Stored Size | Compression | Peak RAM | Cat D 32-Worker QPS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TrajectDB Hot SSD (8-Shard) | **24/24 (100%)** | 79.9 ms | 511.3 ms | 1.0 ms | 40.5 ms | 49.51 GB | 6.99x | — | 170.4 QPS |
| ClickHouse Hot SSD | **24/24 (100%)** | 32.5 ms | 11,991.2 ms | 19.7 ms | 141.7 ms | 46.04 GB | 7.51x | 4.38 GiB | 35.6 QPS |
| TrajectDB Cold GCS (Stateless) | **24/24 (100%)** | 397.0 ms | 1,770.2 ms | 1.0 ms | 42.2 ms | 45.42 GB | 7.62x | — | 175.1 QPS |
| ClickHouse Cold GCS | **24/24 (100%)** | 457.0 ms | 28,329.1 ms | 243.6 ms | 783.2 ms | 114.06 GB | 3.03x | 4.66 GiB | 14.2 QPS |

## 3. Full 24-Query Head-to-Head Results (Cat A / B / C)

| ID | Query | Traject Hot (Warm) | CH Hot (Warm) | Hot Speedup | Traject Cold GCS (Cold / Warm) | CH Cold GCS (Cold / Warm) | Cold Speedup | Parity |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `A1` | 4-Level Tenant: Coding Rust Failing Tests | 1.0 ms | 44.3 ms | **45.18x** | 1,595.0 ms / 0.9 ms | 3,389.2 ms / 906.6 ms | **2.12x** | **PASS** |
| `A2` | 4-Level Tenant: Robotics Safety Stop & Torque > 85 Nm | 1.0 ms | 27.0 ms | **26.96x** | 1,691.2 ms / 1.0 ms | 696.1 ms / 512.1 ms | 0.41x | **PASS** |
| `A3` | 4-Level Tenant: Voice Barge-In & TTFA > 500ms | 1.0 ms | 17.3 ms | **17.27x** | 1,332.9 ms / 1.0 ms | 532.5 ms / 461.2 ms | 0.40x | **PASS** |
| `A4` | 4-Level Tenant: Mega-Elephant High-Cost Anthropic LLM | 1.0 ms | 34.6 ms | **35.28x** | 537.9 ms / 1.1 ms | 943.3 ms / 716.6 ms | **1.75x** | **PASS** |
| `A5` | Rare 0.002% Fulltext Needle #1 (Robotics Emergency) | 0.9 ms | 150.9 ms | **164.00x** | 1,420.5 ms / 0.9 ms | 34,805.8 ms / 772.3 ms | **24.50x** | **PASS** |
| `A6` | Rare 0.002% Fulltext Needle #2 (Coding Segfault) | 1.0 ms | 227.7 ms | **237.17x** | 933.5 ms / 1.1 ms | 32,730.2 ms / 655.5 ms | **35.06x** | **PASS** |
| `A7` | Rare 0.002% Attribute Value Search (ANY_ATTR_CONTAINS) | 1.0 ms | 12.5 ms | **12.29x** | 11,914.4 ms / 0.9 ms | 737.7 ms / 153.8 ms | 0.06x | **PASS** |
| `A8` | Cross-Org/Workspace/Customer Zero-Leak Isolation Gate | 0.8 ms | 4.7 ms | **5.58x** | 361.9 ms / 1.0 ms | 623.4 ms / 94.2 ms | **1.72x** | **PASS** |
| `B1` | 250k-Span Ultra-Monster Full KPI + P50/P95/P99 Rollup | 0.4 ms | 14.0 ms | **31.77x** | 377.1 ms / 0.4 ms | 456.8 ms / 204.7 ms | **1.21x** | **PASS** |
| `B2` | 250k-Span Ultra-Monster GROUP BY observation_type | 0.4 ms | 12.2 ms | **31.28x** | 50.4 ms / 0.4 ms | 703.8 ms / 219.5 ms | **13.96x** | **PASS** |
| `B3` | 250k-Span Ultra-Monster Parent-Child Agent Graph Self-JOIN | 0.7 ms | 22.6 ms | **34.78x** | 323.9 ms / 0.7 ms | 755.7 ms / 516.7 ms | **2.33x** | **PASS** |
| `B4` | 250k-Span Ultra-Monster Top-50 Slowest Spans | 0.6 ms | 13.4 ms | **22.33x** | 545.7 ms / 0.5 ms | 372.9 ms / 241.6 ms | 0.68x | **PASS** |
| `B5` | 250k-Span Ultra-Monster Minute Needle Attribute | 0.4 ms | 11.4 ms | **31.81x** | 14.4 ms / 0.3 ms | 226.8 ms / 110.9 ms | **15.79x** | **PASS** |
| `B6` | TRAJECTORY Pattern Match across 20 Monster Traces (Native vs Multi-CTE) | 1.2 ms | 89.7 ms | **77.29x** | 1,784.2 ms / 1.1 ms | 975.3 ms / 785.1 ms | 0.55x | **PASS** |
| `B7` | Cross-Monster-Trace Leaderboard (All 20 Traces / 2M Spans) | 1.2 ms | 22.5 ms | **18.62x** | 218.6 ms / 1.1 ms | 277.1 ms / 162.6 ms | **1.27x** | **PASS** |
| `B8` | 250k-Span Ultra-Monster #2 (Robotics) Safety & Torque by Model | 0.5 ms | 22.1 ms | **49.09x** | 24.6 ms / 0.5 ms | 438.9 ms / 147.4 ms | **17.88x** | **PASS** |
| `C1` | Coding Fleet: Failure Rates by (code.repo, code.lang) | 1.6 ms | 71.0 ms | **45.24x** | 416.9 ms / 1.4 ms | 403.6 ms / 250.6 ms | 0.97x | **PASS** |
| `C2` | Robotics Fleet: Safety, Torque, Battery & LiDAR by (fleet_id, model) | 1.6 ms | 85.7 ms | **55.27x** | 254.4 ms / 1.5 ms | 457.1 ms / 342.4 ms | **1.80x** | **PASS** |
| `C3` | Voice Fleet: TTFA P95, WER & Barge-In by (audio.codec, deploy.region) | 3.2 ms | 59.4 ms | **18.39x** | 191.8 ms / 3.3 ms | 293.2 ms / 222.3 ms | **1.53x** | **PASS** |
| `C4` | Mega-Elephant: Hourly Dashboard Timeseries | 41.3 ms | 16.3 ms | 0.39x | 465.7 ms / 42.5 ms | 270.2 ms / 267.2 ms | 0.58x | **PASS** |
| `C5` | Eval Scores Point Lookup on 250k-Span Ultra-Monster Trace | 0.5 ms | 8.5 ms | **16.92x** | 353.1 ms / 0.4 ms | 234.8 ms / 129.7 ms | 0.66x | **PASS** |
| `C6` | Eval Scores Fleet Pass-Rate by Eval Name (2M Scores) | 1.3 ms | 7.9 ms | **6.28x** | 1,281.6 ms / 1.1 ms | 64.9 ms / 71.5 ms | 0.05x | **PASS** |
| `C7` | Users Top-50 Rollup on Mega-Elephant Customer | 35.7 ms | 13.8 ms | 0.39x | 211.3 ms / 40.5 ms | 355.5 ms / 226.6 ms | **1.68x** | **PASS** |
| `C8` | Sessions Top-50 Rollup on Mega-Elephant Customer | 69.2 ms | 14.8 ms | 0.21x | 374.7 ms / 67.2 ms | 332.5 ms / 245.5 ms | 0.89x | **PASS** |

## 4. Category D — 32-Worker Concurrent Multi-Tenant Stress (2,000 Mixed Queries)

| Engine | Concurrency | Queries | QPS | P50 | P95 | P99 | Error % | Peak RAM | OOMs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TrajectDB Hot SSD (8-Shard) | 32 | 2,000 | **170.4** | 5.5 ms | 1,123.7 ms | 2,803.8 ms | 0.00% | 0.00 GiB | 0 |
| ClickHouse Hot SSD | 32 | 2,000 | **35.6** | 406.5 ms | 2,887.1 ms | 3,587.8 ms | 0.00% | 4.38 GiB | 0 |
| TrajectDB Cold GCS (Stateless) | 32 | 2,000 | **175.1** | 5.2 ms | 1,197.5 ms | 2,592.8 ms | 0.00% | 0.00 GiB | 0 |
| ClickHouse Cold GCS | 32 | 2,000 | **14.2** | 1,314.2 ms | 5,088.3 ms | 5,584.4 ms | 0.00% | 4.66 GiB | 0 |

## 5. Linear Growth Over Scale (Measured vs. Linearly Projected)

| Scale Tier | Status | Spans | Logical Raw JSON | Shards | TrajectDB Stored | Compression Ratio | Notes |
|---|---|---:|---:|---:|---:|---:|---|
| 1x (Baseline) | **Measured** | 51,707 | 10.9 GB | 1 | 0.5 GB | 23.8x | Single-node real-workload reference snapshot |
| 20x (Distributed) | **Measured** | 1,000,000 | 173.7 GB | 4 | 7.6 GB | 22.9x | 4-shard distributed cluster + GCS publish |
| 200x (This Run) | **Measured** | 10,341,400 | 346.0 GB | 8 | 49.5 GB | 7.0x | 8-shard Multi-Agent + 20 Monster Traces (250k spans/trace) vs ClickHouse Hot & Cold |
| 10 TB Raw | **Linearly Projected** | 298,902,525 | 10,000.0 GB | 232 | 1,430.6 GB | 7.0x | Derived linearly from measured 200x ratio (6.99x) & per-shard footprint |
| 100 TB Raw | **Linearly Projected** | 2,989,025,259 | 100,000.0 GB | 2313 | 14,306.2 GB | 7.0x | Derived linearly from measured 200x ratio (6.99x) & per-shard footprint |
| 1 PB Raw | **Linearly Projected** | 29,890,252,598 | 1,000,000.0 GB | 23123 | 143,061.5 GB | 7.0x | Derived linearly from measured 200x ratio (6.99x) & per-shard footprint |

## 6. Storage Footprint & Monthly Cloud TCO Calculator

Transparent cloud pricing assumptions: GCS Standard `$0.020/GB-mo`, SSD PD `$0.170/GB-mo`, `n2d-standard` compute `$30.84/vCPU-mo` + `$4.13/GiB-RAM-mo`.

| Scale Tier | Status | TrajectDB Hot SSD (Storage / Total) | ClickHouse Hot SSD (Storage / Total) | TrajectDB Cold GCS (Storage / Total) | ClickHouse Cold GCS (Storage / Total) |
|---|---|---:|---:|---:|---:|
| 10.34M Spans (Measured 200x) | Measured | $8 / **$766** | $8 / **$766** | $1 / **$314** | $2 / **$760** |
| 200M Spans (~4 TB Raw) | Linearly Projected | $97 / **$855** | $91 / **$1,606** | $10 / **$323** | $26 / **$3,058** |
| 1B Spans (~20 TB Raw) | Linearly Projected | $486 / **$3,518** | $453 / **$6,516** | $52 / **$1,617** | $132 / **$14,532** |
| 10 TB Raw (~360M Spans) | Linearly Projected | $243 / **$1,759** | $226 / **$3,258** | $26 / **$965** | $66 / **$7,645** |
| 100 TB Raw (~3.6B Spans) | Linearly Projected | $2,432 / **$16,075** | $2,264 / **$31,822** | $262 / **$7,145** | $660 / **$72,662** |
| 1 PB Raw (~36B Spans) | Linearly Projected | $24,320 / **$159,987** | $22,636 / **$311,402** | $2,625 / **$71,139** | $6,601 / **$721,315** |

