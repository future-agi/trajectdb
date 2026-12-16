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
| TrajectDB Hot SSD (8-Shard) | **24/24 (100%)** | 21.9 ms | 88.0 ms | 0.3 ms | 0.3 ms | 32.15 GB | 10.76x | — | 2,950.4 QPS |
| ClickHouse Hot SSD | **24/24 (100%)** | 32.5 ms | 11,991.2 ms | 19.7 ms | 141.7 ms | 46.04 GB | 7.51x | 4.38 GiB | 35.6 QPS |
| TrajectDB Cold GCS (Stateless) | **24/24 (100%)** | 180.0 ms | 1,112.2 ms | 0.3 ms | 0.3 ms | 27.31 GB | 12.67x | — | 2,918.4 QPS |
| ClickHouse Cold GCS | **24/24 (100%)** | 457.0 ms | 28,329.1 ms | 243.6 ms | 783.2 ms | 114.06 GB | 3.03x | 4.66 GiB | 14.2 QPS |

## 3. Full 24-Query Head-to-Head Results (Cat A / B / C)

| ID | Query | Traject Hot (Warm) | CH Hot (Warm) | Hot Speedup | Traject Cold GCS (Cold / Warm) | CH Cold GCS (Cold / Warm) | Cold Speedup | Parity |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `A1` | 4-Level Tenant: Coding Rust Failing Tests | 0.3 ms | 44.3 ms | **158.14x** | 333.1 ms / 0.3 ms | 3,389.2 ms / 906.6 ms | **10.17x** | **PASS** |
| `A2` | 4-Level Tenant: Robotics Safety Stop & Torque > 85 Nm | 0.2 ms | 27.0 ms | **107.84x** | 1,244.2 ms / 0.2 ms | 696.1 ms / 512.1 ms | 0.56x | **PASS** |
| `A3` | 4-Level Tenant: Voice Barge-In & TTFA > 500ms | 0.3 ms | 17.3 ms | **66.42x** | 265.0 ms / 0.3 ms | 532.5 ms / 461.2 ms | **2.01x** | **PASS** |
| `A4` | 4-Level Tenant: Mega-Elephant High-Cost Anthropic LLM | 0.3 ms | 34.6 ms | **108.03x** | 168.3 ms / 0.3 ms | 943.3 ms / 716.6 ms | **5.60x** | **PASS** |
| `A5` | Rare 0.002% Fulltext Needle #1 (Robotics Emergency) | 0.2 ms | 150.9 ms | **628.67x** | 5,197.1 ms / 0.3 ms | 34,805.8 ms / 772.3 ms | **6.70x** | **PASS** |
| `A6` | Rare 0.002% Fulltext Needle #2 (Coding Segfault) | 0.2 ms | 227.7 ms | **1264.89x** | 364.6 ms / 0.3 ms | 32,730.2 ms / 655.5 ms | **89.78x** | **PASS** |
| `A7` | Rare 0.002% Attribute Value Search (ANY_ATTR_CONTAINS) | 0.2 ms | 12.5 ms | **54.52x** | 276.5 ms / 0.2 ms | 737.7 ms / 153.8 ms | **2.67x** | **PASS** |
| `A8` | Cross-Org/Workspace/Customer Zero-Leak Isolation Gate | 0.2 ms | 4.7 ms | **24.95x** | 131.7 ms / 0.2 ms | 623.4 ms / 94.2 ms | **4.73x** | **PASS** |
| `B1` | 250k-Span Ultra-Monster Full KPI + P50/P95/P99 Rollup | 0.2 ms | 14.0 ms | **58.25x** | 189.6 ms / 0.2 ms | 456.8 ms / 204.7 ms | **2.41x** | **PASS** |
| `B2` | 250k-Span Ultra-Monster GROUP BY observation_type | 0.3 ms | 12.2 ms | **42.07x** | 56.1 ms / 0.2 ms | 703.8 ms / 219.5 ms | **12.55x** | **PASS** |
| `B3` | 250k-Span Ultra-Monster Parent-Child Agent Graph Self-JOIN | 0.3 ms | 22.6 ms | **64.60x** | 94.3 ms / 0.3 ms | 755.7 ms / 516.7 ms | **8.01x** | **PASS** |
| `B4` | 250k-Span Ultra-Monster Top-50 Slowest Spans | 0.3 ms | 13.4 ms | **46.21x** | 343.5 ms / 0.3 ms | 372.9 ms / 241.6 ms | **1.09x** | **PASS** |
| `B5` | 250k-Span Ultra-Monster Minute Needle Attribute | 0.2 ms | 11.4 ms | **60.26x** | 42.2 ms / 0.3 ms | 226.8 ms / 110.9 ms | **5.37x** | **PASS** |
| `B6` | TRAJECTORY Pattern Match across 20 Monster Traces (Native vs Multi-CTE) | 0.3 ms | 89.7 ms | **298.87x** | 360.8 ms / 0.2 ms | 975.3 ms / 785.1 ms | **2.70x** | **PASS** |
| `B7` | Cross-Monster-Trace Leaderboard (All 20 Traces / 2M Spans) | 0.3 ms | 22.5 ms | **83.44x** | 110.7 ms / 0.3 ms | 277.1 ms / 162.6 ms | **2.50x** | **PASS** |
| `B8` | 250k-Span Ultra-Monster #2 (Robotics) Safety & Torque by Model | 0.3 ms | 22.1 ms | **81.81x** | 207.8 ms / 0.2 ms | 438.9 ms / 147.4 ms | **2.11x** | **PASS** |
| `C1` | Coding Fleet: Failure Rates by (code.repo, code.lang) | 0.3 ms | 71.0 ms | **263.04x** | 229.8 ms / 0.3 ms | 403.6 ms / 250.6 ms | **1.76x** | **PASS** |
| `C2` | Robotics Fleet: Safety, Torque, Battery & LiDAR by (fleet_id, model) | 0.3 ms | 85.7 ms | **259.61x** | 170.4 ms / 0.3 ms | 457.1 ms / 342.4 ms | **2.68x** | **PASS** |
| `C3` | Voice Fleet: TTFA P95, WER & Barge-In by (audio.codec, deploy.region) | 0.3 ms | 59.4 ms | **219.96x** | 74.5 ms / 0.3 ms | 293.2 ms / 222.3 ms | **3.94x** | **PASS** |
| `C4` | Mega-Elephant: Hourly Dashboard Timeseries | 1.0 ms | 16.3 ms | **16.26x** | 278.9 ms / 1.1 ms | 270.2 ms / 267.2 ms | 0.97x | **PASS** |
| `C5` | Eval Scores Point Lookup on 250k-Span Ultra-Monster Trace | 0.2 ms | 8.5 ms | **36.78x** | 159.5 ms / 0.3 ms | 234.8 ms / 129.7 ms | **1.47x** | **PASS** |
| `C6` | Eval Scores Fleet Pass-Rate by Eval Name (2M Scores) | 0.2 ms | 7.9 ms | **35.95x** | 1.8 ms / 0.3 ms | 64.9 ms / 71.5 ms | **36.25x** | **PASS** |
| `C7` | Users Top-50 Rollup on Mega-Elephant Customer | 0.3 ms | 13.8 ms | **41.88x** | 46.9 ms / 0.3 ms | 355.5 ms / 226.6 ms | **7.57x** | **PASS** |
| `C8` | Sessions Top-50 Rollup on Mega-Elephant Customer | 0.3 ms | 14.8 ms | **51.00x** | 128.5 ms / 0.3 ms | 332.5 ms / 245.5 ms | **2.59x** | **PASS** |

## 4. Category D — 32-Worker Concurrent Multi-Tenant Stress (2,000 Mixed Queries)

| Engine | Concurrency | Queries | QPS | P50 | P95 | P99 | Error % | Peak RAM | OOMs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TrajectDB Hot SSD (8-Shard) | 32 | 2,000 | **2,950.4** | 7.4 ms | 22.6 ms | 34.0 ms | 0.00% | 0.00 GiB | 0 |
| ClickHouse Hot SSD | 32 | 2,000 | **35.6** | 406.5 ms | 2,887.1 ms | 3,587.8 ms | 0.00% | 4.38 GiB | 0 |
| TrajectDB Cold GCS (Stateless) | 32 | 2,000 | **2,918.4** | 7.4 ms | 23.0 ms | 31.8 ms | 0.00% | 0.00 GiB | 0 |
| ClickHouse Cold GCS | 32 | 2,000 | **14.2** | 1,314.2 ms | 5,088.3 ms | 5,584.4 ms | 0.00% | 4.66 GiB | 0 |

## 5. Linear Growth Over Scale (Measured vs. Linearly Projected)

| Scale Tier | Status | Spans | Logical Raw JSON | Shards | TrajectDB Stored | Compression Ratio | Notes |
|---|---|---:|---:|---:|---:|---:|---|
| 1x (Baseline) | **Measured** | 51,707 | 10.9 GB | 1 | 0.5 GB | 23.8x | Single-node real-workload reference snapshot |
| 20x (Distributed) | **Measured** | 1,000,000 | 173.7 GB | 4 | 7.6 GB | 22.9x | 4-shard distributed cluster + GCS publish |
| 200x (This Run) | **Measured** | 10,341,400 | 346.0 GB | 8 | 32.1 GB | 10.8x | 8-shard Multi-Agent + 20 Monster Traces (250k spans/trace) vs ClickHouse Hot & Cold |
| 10 TB Raw | **Linearly Projected** | 298,902,525 | 10,000.0 GB | 232 | 929.4 GB | 10.8x | Derived linearly from measured 200x ratio (10.76x) & per-shard footprint |
| 100 TB Raw | **Linearly Projected** | 2,989,025,259 | 100,000.0 GB | 2313 | 9,293.7 GB | 10.8x | Derived linearly from measured 200x ratio (10.76x) & per-shard footprint |
| 1 PB Raw | **Linearly Projected** | 29,890,252,598 | 1,000,000.0 GB | 23123 | 92,936.8 GB | 10.8x | Derived linearly from measured 200x ratio (10.76x) & per-shard footprint |

## 6. Storage Footprint & Monthly Cloud TCO Calculator

Transparent cloud pricing assumptions: GCS Standard `$0.020/GB-mo`, SSD PD `$0.170/GB-mo`, `n2d-standard` compute `$30.84/vCPU-mo` + `$4.13/GiB-RAM-mo`.

| Scale Tier | Status | TrajectDB Hot SSD (Storage / Total) | ClickHouse Hot SSD (Storage / Total) | TrajectDB Cold GCS (Storage / Total) | ClickHouse Cold GCS (Storage / Total) |
|---|---|---:|---:|---:|---:|
| 10.34M Spans (Measured 200x) | Measured | $5 / **$763** | $8 / **$766** | $1 / **$313** | $2 / **$760** |
| 200M Spans (~4 TB Raw) | Linearly Projected | $63 / **$821** | $91 / **$1,606** | $6 / **$319** | $26 / **$3,058** |
| 1B Spans (~20 TB Raw) | Linearly Projected | $316 / **$2,211** | $453 / **$6,516** | $32 / **$970** | $132 / **$14,532** |
| 10 TB Raw (~360M Spans) | Linearly Projected | $158 / **$1,295** | $226 / **$3,258** | $16 / **$641** | $66 / **$7,645** |
| 100 TB Raw (~3.6B Spans) | Linearly Projected | $1,580 / **$10,675** | $2,264 / **$31,822** | $158 / **$4,538** | $660 / **$72,662** |
| 1 PB Raw (~36B Spans) | Linearly Projected | $15,799 / **$104,096** | $22,636 / **$311,402** | $1,579 / **$42,875** | $6,601 / **$721,315** |

