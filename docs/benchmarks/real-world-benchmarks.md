# Real-World Benchmarks & Public Dataset Handbook

Every benchmark in this handbook is **reproducible** with a committed harness. The harnesses measure live end-to-end over real HTTP/1.1 + JSON sockets against the compiled release binary (`target/release/trajectdb`). The public dataset harness bypasses the SQL query-result cache explicitly and asserts `query_cache_hits_delta == 0` via `/api/v1/stats` on every run.

> **Reproduction status**
>
> The [dataset runner](https://github.com/future-agi/trajectdb/blob/main/deploy/benchmarks/bench_real_world_datasets.py) is available. No complete historical report with the machine, binary and cache counters for the dataset, production-matrix or chaos measurements is linked here, so this page reports no timings for them. The codec results in section 4 come from a committed artifact.

### Test Environment & Durable Configuration

| Parameter | Configuration |
| :--- | :--- |
| **Hardware & OS** | Record your own host. The runners print the machine architecture and CPU count at start-up. |
| **Binary** | `target/release/trajectdb` (`cargo build --locked --release`) |
| **Durability Mode** | Default durable WAL (`--wal-fsync-every 1`, `fsync` per write batch) |
| **Compression Profile** | `profile=balanced`, the server default (in-tree Rust lossless codecs plus conditional `Zstd` through C `libzstd` / `zstd-sys`, with the BLAKE3 Merkle-DAG active) |
| **Query Caching** | Explicitly bypassed on every iteration (`query_cache_hits_delta == 0`) |
| **Transport** | Live HTTP/1.1 + JSON sockets (cold-start + warm steady-state P50 / P99) |

---

## 1. Real-World Public Dataset Benchmarks

[`deploy/benchmarks/bench_real_world_datasets.py`](https://github.com/future-agi/trajectdb/blob/main/deploy/benchmarks/bench_real_world_datasets.py) downloads **three genuine public datasets** directly from upstream GitHub Releases and Hugging Face, with **zero synthetic fallback**. It rejects a download below a minimum size and records each file's SHA-256 in its JSON output. It then ingests each dataset into a clean release binary and runs cache-bypassed queries (`query_cache_hits_delta == 0`).

### Inputs and execution

Review the runner's dataset sources, licenses, dependency requirements and storage paths. Use a dedicated scratch volume and isolate test data from application workloads. The runner downloads external inputs into `--cache-dir` (default `/tmp/trajectdb_real_datasets/`). Choose datasets with `--datasets ghcp,swe_smith,droid`, the GHCP shard count with `--ghcp-shards` (default `10`) and the native `SensorFrame` count with `--droid-sensor-frames` (default `2500`). Inspect the CLI before choosing an input and record the exact revision.

### Run It Yourself

<!-- illustrative -->
```bash
cargo build --locked --release

# Inspect the CLI first
python3 deploy/benchmarks/bench_real_world_datasets.py --help

# Uses uv to provide pyarrow for Parquet decoding; caches downloads in /tmp/trajectdb_real_datasets/
uv run --python 3.12 --with pyarrow python3 deploy/benchmarks/bench_real_world_datasets.py
```

### Upstream Datasets

| # | Dataset | Upstream Public URL | License |
| :---: | :--- | :--- | :--- |
| **1** | **Azure GitHub Copilot Coding Agent 2026** | `https://github.com/Azure/AzurePublicDataset/releases/download/ghcp-coding-agent-2026/date.2026-06-06.tar.gz` | CC-BY |
| **2** | **SWE-bench / SWE-smith Trajectories** | `https://huggingface.co/datasets/SWE-bench/SWE-smith-trajectories/resolve/refs%2Fconvert%2Fparquet/default/tool/0004.parquet` | MIT |
| **3** | **LeRobot v3.0 DROID 1.0.1** | `https://huggingface.co/datasets/lerobot/droid_1.0.1/resolve/main/data/chunk-000/file-000.parquet` | Apache-2.0 |

### Storage, Compression, Durable Ingest & Memory Breakdown

For each dataset the runner reports the following in its JSON output (`--output-json`, default `/tmp/trajectdb_real_datasets/benchmark_results.json`):

| Reported metric | What it measures |
| :--- | :--- |
| **Records** | Spans ingested (GHCP turns and tool calls, SWE-smith assistant and tool turns, DROID frames) plus native `SensorFrame`s for DROID |
| **Durable Ingest (`--wal-fsync-every 1`)** | Records per second, ingest seconds, JSON MiB/s and flush seconds |
| **`.tseg` Columnar** | Columnar segment bytes, ratio against the raw source and bytes per record |
| **`.tidx` FST Index** | Full-text index bytes |
| **Merkle `chunks/`** | Content-addressed message chunk bytes and Merkle-DAG dedup |
| **Total Storage (`.tseg`+`.tidx`+Merkle) / Incl. WAL** | Persistent footprint with and without `wal/` + `wal_archive/` |
| **Peak RSS (Flush / Final)** | Server resident memory after flush and at the end of the query phase |
| **SHA-256** | Digest of the downloaded upstream file |

---

### 1A. Azure GitHub Copilot Coding Agent 2026

| QID | Query / Workload | Exact SQL / Endpoint | Index / Execution Path |
| :--- | :--- | :--- | :--- |
| **T1** | Global Recent Spans (Top-50 DESC) | `SELECT trace_id, session_id, model, tool_name, duration_ms, start_ns FROM spans ORDER BY start_ns DESC LIMIT 50` | ZoneMap `start_ns` DESC + Top-K early stop |
| **T2** | Exact Real Session Lookup | `SELECT trace_id, span_id, model, tool_name, duration_ms FROM spans WHERE session_id = '<sample_session>' LIMIT 50` | `session_bloom` + Top-K early stop |
| **T3** | Exact Rare HTTP Status Attribute | `SELECT trace_id, session_id, model, attributes->'http.status_code' FROM spans WHERE attributes->'http.status_code' = 'RequestEntityTooLarge'` | `attr_val_bloom` + `SA02` typed subcolumn |
| **T4** | Partial Substring `ILIKE` + `CONTAINS` | `SELECT trace_id, tool_name, duration_ms FROM spans WHERE name ILIKE '%replace_string%' AND CONTAINS(tool_name, 'file') LIMIT 50` | `.tidx` FST postings + `trigram_bloom` |
| **T5** | Linear Regex (`~*`) on Rare Tool Attr | `SELECT trace_id, tool_name, attributes->>'tool.name' FROM spans WHERE attributes->>'tool.name' ~* '^tool_960e73fa'` | Literal trigram extraction + linear NFA regex |
| **T6** | Numeric Range (`BETWEEN` + Tokens + Cache%) | `SELECT COUNT(*), AVG(duration_ms), SUM(cache_read_tokens) FROM spans WHERE duration_ms BETWEEN 5000 AND 30000 AND input_tokens > 50000 AND attributes->'tokens.cached_pct' > 80.0` | Vectorized columnar + `SA02` ALP float scan |
| **T7** | Hourly Multi-Series Graph (HLL + P95 + Err%) | `SELECT toStartOfHour(start_ns) AS hr, model, COUNT(*) AS calls, COUNT(DISTINCT trace_id) AS turns, COUNT(DISTINCT session_id) AS sessions, P50(duration_ms) AS p50, P95(duration_ms) AS p95, COUNT_IF(status = 'ERROR') * 100.0 / COUNT(*) AS err_pct, SUM(input_tokens) AS prompt_toks, SUM(cache_read_tokens) AS cached_toks FROM spans WHERE kind = 'LLM' GROUP BY hr, model ORDER BY hr ASC, calls DESC` | Parallel vectorized `GROUP BY` + HLL++ + DDSketch |
| **T8** | LLM Latency Histogram (`WIDTH_BUCKET` 10) | `SELECT WIDTH_BUCKET(duration_ms, 0, 20000, 10) AS bucket, COUNT(*) AS cnt FROM spans WHERE kind = 'LLM' GROUP BY 1 ORDER BY 1 ASC` | Vectorized L1 flat-array `WIDTH_BUCKET` |
| **T9a** | Columnar Traces Entity Rollup (Top-20) | `SELECT trace_id, session_id, span_count, start_ns, end_ns FROM traces ORDER BY span_count DESC LIMIT 20` | Columnar `traces` entity rollup |
| **T9b** | Columnar Sessions Entity Rollup (Top-20) | `SELECT session_id, trace_count, span_count FROM sessions ORDER BY span_count DESC LIMIT 20` | Columnar `sessions` entity rollup |
| **T9c** | Columnar Users Entity Rollup (Top-20) | `SELECT user_id, trace_count, session_count, span_count FROM users ORDER BY span_count DESC LIMIT 20` | Columnar `users` entity rollup |
| **T10** | Global `ANY_ATTR_CONTAINS` | `SELECT trace_id, model, attributes->'http.status_code' FROM spans WHERE ANY_ATTR_CONTAINS('RequestEntityTooLarge')` | `attr_trigram_bloom` + `.tidx` FST |
| **T11** | Trace Tree + Semantic Failure Clustering | `GET /api/v1/traces/<id>/tree` + `POST /api/v1/cluster` (`{"entity":"failures","k":5}`) | Trace Bloom + K-means failure clustering |

---

### 1B. SWE-bench / SWE-smith Multi-Turn Coding Agent Trajectories

| QID | Query / Workload | Exact SQL / Endpoint | Index / Execution Path |
| :--- | :--- | :--- | :--- |
| **S1** | Exact Model + Resolved Filter | `SELECT trace_id, session_id, model, step_index FROM spans WHERE model = 'gpt-4o-2024-08-06' AND attributes->'resolved' = true LIMIT 50` | Dictionary-encoded `model` + `SA02` bool subcolumn |
| **S2** | Exact Rare Repo Attribute | `SELECT trace_id, session_id, model, attributes->'repo' FROM spans WHERE attributes->'repo' = 'pyca__pyopenssl' LIMIT 50` | `attr_val_bloom` + `SA02` typed subcolumn |
| **S3** | Partial Substring `ILIKE` + `CONTAINS` | `SELECT trace_id, session_id, model FROM spans WHERE session_id ILIKE '%charset_normalizer%' AND CONTAINS(attributes->'repo', 'charset') LIMIT 50` | `.tidx` FST postings + `attr_trigram_bloom` |
| **S4** | Linear Regex (`~*`) on Instance ID Attr | `SELECT trace_id, model, attributes->>'instance_id' FROM spans WHERE attributes->>'instance_id' ~* 'pdfplumber\|exceptiongroup' LIMIT 50` | Trigram filter + linear NFA regex |
| **S5** | Numeric Range (`step_index` + `patch_bytes`) | `SELECT COUNT(*), AVG(attributes->'patch_bytes'), MAX(input_tokens) FROM spans WHERE step_index BETWEEN 10 AND 40 AND attributes->'patch_bytes' > 2000 AND input_tokens > 1000` | Vectorized columnar + `SA02` numeric scan |
| **S6** | Multi-Series Model × Kind Rollup | `SELECT model, kind, COUNT(*) AS turns, COUNT(DISTINCT trace_id) AS trajs, COUNT(DISTINCT user_id) AS orgs, P50(input_tokens) AS p50_in, P95(input_tokens) AS p95_in, COUNT_IF(status = 'ERROR') * 100.0 / COUNT(*) AS term_err_pct FROM spans GROUP BY model, kind ORDER BY turns DESC` | Vectorized `GROUP BY` + HLL++ + DDSketch |
| **S7a** | Columnar Traces + Child Repo Attr Filter | `SELECT trace_id, user_id, span_count FROM traces WHERE attributes->'repo' = 'davidhalter__parso' ORDER BY span_count DESC LIMIT 20` | Columnar `traces` rollup + child attr pushdown |
| **S7b** | Columnar Users (Repo Org) Rollup Top-20 | `SELECT user_id, trace_count, session_count, span_count FROM users ORDER BY span_count DESC LIMIT 20` | Columnar `users` entity rollup |
| **S7c** | Columnar Sessions (Task Instance) Rollup | `SELECT session_id, user_id, trace_count, span_count FROM sessions ORDER BY span_count DESC LIMIT 20` | Columnar `sessions` entity rollup |
| **S8** | Global `ANY_ATTR_CONTAINS` | `SELECT trace_id, model, attributes->'repo' FROM spans WHERE ANY_ATTR_CONTAINS('pyopenssl') LIMIT 50` | `attr_trigram_bloom` + `.tidx` FST |
| **S9a** | Trace-Scoped `SEARCH_TEXT` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE trace_id = '<sample_tid>' AND SEARCH_TEXT('UnicodeDecodeError') LIMIT 20` | `trace_bloom` + `.tidx` FST row-ID jump |
| **S9b** | High-Frequency `SEARCH_TEXT('import')` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE SEARCH_TEXT('import') LIMIT 10` | `.tidx` FST posting intersection + early stop |
| **S9c** | Repo-Scoped `SEARCH_TEXT('UnicodeDecodeError')` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE attributes->'repo' = 'jawah__charset_normalizer' AND SEARCH_TEXT('UnicodeDecodeError') LIMIT 50` | `attr_val_bloom` + `.tidx` FST row-ID jump |
| **S9d** | **Global Unfiltered `SEARCH_TEXT('UnicodeDecodeError')`** | `SELECT trace_id, session_id, model, step_index FROM spans WHERE SEARCH_TEXT('UnicodeDecodeError') LIMIT 50` | **`.tidx` FST + 128-row FOR bitpacked row-ID jump** |
| **S10** | Trajectory Tree + Unresolved Clustering | `GET /api/v1/traces/<id>/tree` + `POST /api/v1/cluster` (`{"entity":"failures","k":5}`) | Trace Bloom + K-means failure clustering |

---

### 1C. LeRobot v3.0 DROID 1.0.1 Robotics Trajectories (Frames + Native `SensorFrame`s)

| QID | Query / Workload | Exact SQL / Endpoint | Index / Execution Path |
| :--- | :--- | :--- | :--- |
| **R1** | Exact Robotics Lab Search | `SELECT trace_id, user_id, step_index, attributes->'ee_z' FROM spans WHERE model = 'PennPAL lab' LIMIT 50` | Dictionary-encoded `model` + early stop |
| **R2** | Exact Teleoperator Search | `SELECT trace_id, model, step_index, attributes->'gripper_pos' FROM spans WHERE user_id = 'ah6fcd56' LIMIT 50` | `user_bloom` + early stop |
| **R3** | Partial Substring `ILIKE` + `CONTAINS` | `SELECT trace_id, model, user_id FROM spans WHERE attributes->'building' ILIKE '%Mila%' AND CONTAINS(model, 'Kitchen') LIMIT 50` | `attr_trigram_bloom` + `.tidx` FST |
| **R4** | Linear Regex (`~*`) on Lab Building Attr | `SELECT trace_id, model, attributes->>'building' FROM spans WHERE attributes->>'building' ~* '^Bayes.*Kitchen' LIMIT 50` | Trigram filter + linear NFA regex |
| **R5** | 3D Kinematics + Gripper + Reward | `SELECT COUNT(*), AVG(attributes->'ee_z'), MAX(attributes->'gripper_pos') FROM spans WHERE attributes->'ee_z' BETWEEN 0.40 AND 0.65 AND attributes->'gripper_pos' > 0.5 AND attributes->'reward' > 0.0` | `SA02` ALP float subcolumns + vectorized SIMD scan |
| **R6** | Multi-Series Lab Fleet Rollup | `SELECT model AS lab, COUNT(*) AS frames, COUNT(DISTINCT trace_id) AS episodes, COUNT(DISTINCT user_id) AS collectors, AVG(attributes->'ee_z') AS avg_z, P95(step_index) AS p95_len, COUNT_IF(status = 'OK') * 100.0 / COUNT(*) AS success_pct FROM spans GROUP BY model ORDER BY frames DESC LIMIT 15` | Vectorized `GROUP BY` + HLL++ + DDSketch |
| **R7a** | Episode Step Histogram (`WIDTH_BUCKET` 10) | `SELECT WIDTH_BUCKET(step_index, 0, 1000, 10) AS bucket, COUNT(*) AS frames FROM spans GROUP BY 1 ORDER BY 1 ASC` | Vectorized L1 flat-array `WIDTH_BUCKET` |
| **R7b** | Joint-0 Angle Histogram (`Gates` Lab) | `SELECT WIDTH_BUCKET(attributes->'j0', -2.5, 2.5, 10) AS bucket, COUNT(*) AS frames FROM spans WHERE model = 'Gates' GROUP BY 1 ORDER BY 1 ASC` | Vectorized L1 shredded float `WIDTH_BUCKET` |
| **R7c** | Global Joint-0 `WIDTH_BUCKET(-3,3,12)` | `SELECT WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 12) AS bucket, COUNT(*) AS frames FROM spans GROUP BY 1 ORDER BY 1 ASC` | Vectorized L1 shredded float `WIDTH_BUCKET` |
| **R8a** | Columnar Episode (`traces`) Rollup Top-20 | `SELECT trace_id, user_id, span_count FROM traces ORDER BY span_count DESC LIMIT 20` | Columnar `traces` entity rollup |
| **R8b** | Columnar Teleoperator (`users`) Rollup Top-20 | `SELECT user_id, trace_count, session_count, span_count FROM users ORDER BY span_count DESC LIMIT 20` | Columnar `users` entity rollup |
| **R8c** | Columnar Episode `sessions` Rollup Top-20 | `SELECT session_id, user_id, trace_count, span_count FROM sessions ORDER BY span_count DESC LIMIT 20` | Columnar `sessions` entity rollup |
| **R9** | Global `ANY_ATTR_CONTAINS('PennPAL')` | `SELECT trace_id, model, user_id FROM spans WHERE ANY_ATTR_CONTAINS('PennPAL') LIMIT 50` | `attr_trigram_bloom` + `.tidx` FST |
| **R10a** | Payload `CONTAINS(output_text, 'windowsill')` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE CONTAINS(output_text, 'windowsill') LIMIT 50` | `.tidx` FST postings + row-ID jump |
| **R10b** | Global Unfiltered `SEARCH_TEXT('windowsill')` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE SEARCH_TEXT('windowsill') LIMIT 50` | **`.tidx` FST segment pruning + row-ID jump** |
| **R10c** | Payload `CONTAINS(output_text, 'dishwasher')` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE CONTAINS(output_text, 'dishwasher') LIMIT 50` | `.tidx` FST postings + row-ID jump |
| **R11a** | Native `sensor_frames` Episode Summary | `SELECT episode_id, COUNT(*) AS frames, MAX(step_index) AS max_step, SUM(reward) AS total_reward FROM sensor_frames GROUP BY episode_id ORDER BY frames DESC` | Native `sensor_frames` table scan + `GROUP BY` |
| **R11b** | Native `sensor_frames` Point Episode Filter | `SELECT frame_id, episode_id, step_index, reward FROM sensor_frames WHERE episode_id = 'droid_ep_00000' AND step_index BETWEEN 0 AND 100` | Native `sensor_frames` episode & step filter |
| **R12** | LeRobot v3 Export + Failed Episode Cluster | `GET /api/v1/robotics/episodes/<id>/lerobot` + `POST /api/v1/cluster` (`{"entity":"failures","k":5}`) | Native LeRobot RLDS v3 exporter + K-means |

For each query the runner records the cold, P50 and P99 latency, segments scanned and pruned, and the returned row count. R11b and R12 use the first ingested `SensorFrame` episode.

> **Architectural Tradeoffs to Watch:**
> 1. **Durable WAL Default (`--wal-fsync-every 1`):** Batch span ingestion amortizes a single WAL `fsync` across each `200–1,000`-span batch. Single-record `POST /api/v1/robotics/frames` (`SensorFrame`) pays one `fsync` per frame, so it is much slower per record. Batch ingestion or `--wal-fsync-every N` raises single-record ingest throughput when relaxed durability is acceptable.
> 2. **`.tidx` FST Storage Footprint:** Row-ID-aligned `.tidx` FST inverted indexes make global full-corpus `SEARCH_TEXT` fast on large transcripts and robot instruction text. They can occupy more space than the core `.tseg` + Merkle footprint, which stays compact. Compare both in the storage breakdown.
> 3. **High-Frequency Token Intersection:** Very common tokens (for example `S9b` `SEARCH_TEXT('import')`, `T4` and `S3`) traverse dense FST posting lists. Point lookups, exact attribute filters, linear regexes and numeric scans touch far less data.

---

## 2. 22-Query Multi-Tenant Production Matrix (`1× → 10× → 100×`)

[`deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py`](https://github.com/future-agi/trajectdb/blob/main/deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py) replays a multi-tenant enterprise telemetry workload (nested `fi.*`/`gen_ai.*`/`customer.*` attributes per span, up to **1,000 enterprise projects, 100,000 end-users and 25,000 late-arriving eval scores** at `100×`) across all **22 production query classes (`Q1–Q22`)**, ingesting with 16 concurrent writers:

<!-- illustrative -->
```bash
cargo build --locked --release
python3 deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py --scales 1x,10x,100x
```

### Scale Tiers

| Tier | Target Spans | Projects / Late Eval Scores |
| :--- | :---: | :---: |
| **`1×`** | `50,000` | `50` / `2,000` |
| **`10×`** | `500,000` | `500` / `10,000` |
| **`100×`** | `5,000,000` | `1,000` / `25,000` |

The runner reports sustained ingest, `.tseg` disk against raw JSON, bytes per span, segment count and peak RSS per tier. An optional `--prod-sample-jsonl <file>` replays a small read-only sample exported from ClickHouse instead of the generated rows.

### The 22 Production Query Classes (SQL Cache Bypassed)

| Query | Workload Class |
| :--- | :--- |
| **Q1** | Global Paginated Top-50 (`ORDER BY start_ns DESC LIMIT 50`) |
| **Q2** | Single-Tenant Top-50 (`proj_0042`) |
| **Q3** | Deep Offset Pagination (`OFFSET 200 LIMIT 50`) |
| **Q4** | Exact Shredded Attribute (`attr_val_bloom`) |
| **Q5** | Nested ALP Float Attr + Cost (`temperature > 0.7 AND cost > 0.005`) |
| **Q6** | Attribute Substring `ILIKE` (`attr_trigram_bloom`) |
| **Q7** | Exact End-User Lookup (`user_bloom`) |
| **Q8** | End-User Substring `ILIKE` (`trigram_bloom`) |
| **Q9** | Span Name Substring `ILIKE` (`trigram_bloom`) |
| **Q10** | Multi-Model `IN (...)` Tenant `GROUP BY model` |
| **Q11** | Global Full-Fleet Rollup (`GROUP BY model`) |
| **Q12** | Global `O(1)` ZoneMap KPI (`COUNT, MIN/MAX`) |
| **Q13** | Single Trace Tree (`GET /api/v1/traces/<id>/tree`) |
| **Q14** | Late Eval Scores Rollup (`FROM scores GROUP BY name`) |
| **Q15** | Autocomplete / CH HTTP / Tenant RLS (leak check) |
| **Q16** | Hourly Multi-Series Graph (`DATE_TRUNC` + HLL++ + P95 + Err%) |
| **Q17** | Latency Histogram (`WIDTH_BUCKET`) |
| **Q18** | Linear-Time Regex (`~*`) + `ANY_ATTR_CONTAINS` |
| **Q19** | Eval Semi-Join (`trace_id IN (SELECT ... FROM scores)`) |
| **Q20** | Columnar `traces` Rollup + Child-Attr (RLS) |
| **Q21** | Columnar `users` Top-20 Spend (RLS) |
| **Q22** | Attribute Values Dict / RLS Entity Clustering |

---

## 3. 3-Shard `SIGKILL` Multi-Node Chaos/Soak Oracle Harness (`deploy/chaos/chaos_soak_runner.py`)

[`deploy/chaos/chaos_soak_runner.py`](https://github.com/future-agi/trajectdb/blob/main/deploy/chaos/chaos_soak_runner.py) runs live OS processes (storage shards + Coordinator) under continuous concurrent writes, analytical SQL reads, live compactions, and repeated **`SIGKILL` (`kill -9`)** crashes, verified against an indexed external **SQLite write oracle** plus per-shard `VERIFY INTEGRITY`:

<!-- illustrative -->
```bash
python3 deploy/chaos/chaos_soak_runner.py \
  --binary target/release/trajectdb \
  --duration-secs 60 \
  --shards 3 \
  --kill-interval-secs 12 \
  --report /tmp/trajectdb_real_datasets/chaos_soak_60s.json
```

| Chaos & Endurance Dimension (`chaos_soak_runner.py`) | What the Harness Checks |
| :--- | :--- |
| **Overall Verdict & Wall-Clock Time** | `PASS` only with an empty `failures` list, after the post-soak flush, SQLite audit and per-shard `VERIFY INTEGRITY` |
| **Zero-Loss Durability (External SQLite Oracle)** | Every acknowledged `(span_id, trace_id)` is present across the shards: zero lost spans, zero lost traces |
| **Active `SIGKILL` Crashes & Live Compactions** | Shards are killed while writes continue, shortly after a compaction request, restarted from disk, and WAL + `.tseg` recovery is timed while `FLUSH` + `COMPACT` cycles continue. Whether a kill overlaps a compaction depends on timing |
| **Deep Integrity Scrub (`VERIFY INTEGRITY`)** | `all_shards_healthy = true` and zero corruptions on every shard |
| **Concurrent Analytical SQL During Active `SIGKILL`s** | Successful SQL query count and P50 / P95 / P99 latency alongside acknowledged write batches |
| **Bounded RSS Across All Processes** | Aggregate RSS stays under `--max-rss-mb` and within `--max-rss-growth-factor` of the post-warm-up baseline |

The structured JSON report is written to `--report`.

### Separate restart test

This [local restart test](../operations/production-deployment.md#testing-local-recovery) is separate from the dataset and query benchmarks on this page. It uses concurrent JSON writers and eight rotating SQL queries against unreplicated shards. Its SQLite ledger checks acknowledged IDs after recovery from local storage. Process timing and the number of requests vary between runs, so its counts and latencies are not benchmark results.

---

## 4. Live Multimodal Lossless Codec HTTP Benchmark (`bench_lossless_codecs.py`)

[`deploy/benchmarks/bench_lossless_codecs.py`](https://github.com/future-agi/trajectdb/blob/main/deploy/benchmarks/bench_lossless_codecs.py) exercises the live HTTP APIs (`/api/v1/blobs`, `/api/v1/media/image`, `/api/v1/spans/batch`, `/api/v1/stats`) against a compiled server (`profile=balanced`), verifying **SHA-256 bit-exact round-trips** before and after a full cold server restart plus `VERIFY INTEGRITY`. To repeat the synthetic codec workload against a local build, run from the repository root:

<!-- illustrative -->
```bash
python3 deploy/benchmarks/bench_lossless_codecs.py --profile balanced --binary target/release/trajectdb
```

The synthetic inputs in `deploy/benchmarks/bench_lossless_codecs.py` produced the following results on a local Darwin arm64 debug server with `--compression-profile balanced`, recorded in [`deploy/benchmarks/codec_benchmark_results.json`](https://github.com/future-agi/trajectdb/blob/main/deploy/benchmarks/codec_benchmark_results.json). Blob rows go through `/api/v1/blobs`, image rows through `/api/v1/media/image` and the vector row through `/api/v1/spans/batch`:

| Synthetic input | Blob format or image codec | Raw bytes | Stored bytes | Raw / stored |
| :--- | :--- | ---: | ---: | ---: |
| Synthetic PNG (256x256 RGBA) | `png` | `4,279 B` | `4,481 B` | `0.95×` |
| JFIF header and synthetic bytes (32 KiB) | `jpeg` | `32,768 B` | `33,059 B` | `0.99×` |
| FastCDC 256 KiB Binary Blob (orig) | `unknown` | `262,144 B` | `263,274 B` | `1.00×` |
| FastCDC 256 KiB + 37B Prefix Shift | `unknown` | `262,181 B` | `18,278 B` | `14.34×` |
| 256 KiB Structured JSON Trace Log | `unknown` | `262,144 B` | `8,337 B` | `31.44×` |
| 256x256 RGBA8 UI Keyframe (TI01) | `ti01_lz4_fast` | `262,144 B` | `23,496 B` | `11.16×` |
| 256x256 RGBA8 +3% Next Frame (Delta 1) | `fd01_td01_lz4_fast` | `262,144 B` | `1,949 B` | `134.50×` |
| 256x256 RGBA8 +2% Frame (Delta 2) | `fd01_td01_lz4_fast` | `262,144 B` | `1,971 B` | `133.00×` |
| 256x256 RGBA8 +2% Frame (Delta 3) | `fd01_td01_lz4_fast` | `262,144 B` | `2,358 B` | `111.17×` |
| 256x256 RGBA8 +2% Frame (Delta 4) | `fd01_td01_lz4_fast` | `262,144 B` | `1,468 B` | `178.57×` |
| 256x256 RGB8 Camera Frame (TI01) | `ti01_zstd` | `196,608 B` | `3,425 B` | `57.40×` |
| 256x256 Gray16 Depth Map (TI01) | `ti01_zstd` | `131,072 B` | `2,273 B` | `57.66×` |
| 256 × 128-dim `f32` Vectors (`.thnsw` v3, `/api/v1/stats` after flush) | `THN3` + `TV01` | `131,072 B` | `113,354 B` | `1.16×` |

- **Live `/api/v1/stats` telemetry:** `compression_profile = "balanced"`, all 16 `supported_codecs` active, `merkle_dedup_ratio = 6.749×`, `vector_raw_bytes = 131072`, `vector_compressed_bytes = 113354`.
- **Cold Server Restart + `VERIFY INTEGRITY`:** `5/5` blobs + `7/7` images (including the 4-hop `FD01`/`TD01` delta chain) recovered SHA-256 bit-exact after a full server restart; `VERIFY INTEGRITY` returned `healthy = true, corruptions = 0, chunks_blake3 = 34, segments = 1` in `193.08 ms`.

---

## 5. Radical Transparency & Methodology Notes

We publish every methodological nuance explicitly alongside our measurements:

1. **Zero Cache Hits Verified:** Every SQL iteration appends a unique `-- {qid}_{i}_{nonce}` comment (changing the query-result cache key) and asserts `query_cache_hits_delta == 0` via `/api/v1/stats` across all runs.
2. **DROID Column Projection Ratio:** On Dataset 3 (DROID 1.0.1), the `.tseg` ingest projects **17 Parquet columns**. The upstream Parquet file contains additional non-projected columns, so compare the `.tseg` + Merkle size with the uncompressed 17-column Arrow table the runner reports, not with the full Parquet schema.
3. **SWE-smith Field Normalization:** Because upstream `SWE-smith` Parquet rows omit per-turn wall-clock timestamps and exact tokenizer counts, the harness assigns monotonic synthetic timestamps and `chars // 4` token estimates, capping each ingested prefix window at `10` messages / `1,024 B` per message. The growing prefixes are still real multi-turn conversation text, deduplicated by the BLAKE3 Merkle-DAG.
4. **DROID Native `SensorFrame` Absent Hardware Fields:** Upstream DROID tabular Parquet omits robot battery, thermal sensor, VLA inference latency, and the 7th quaternion element of `ee_pose`; those absent fields use fixed placeholder constants during `SensorFrame` ingestion.
5. **Early-Stop vs. Pure Bloom/Trigram/FST Pruning:** On `LIMIT 50` queries, reported `segments_pruned` includes both Bloom/ZoneMap/FST skips and Top-K early-stop skips. Queries without a `LIMIT`, such as `T3` and `T10`, get no early-stop assistance, so their `segments_pruned` reflects pure Bloom/trigram/FST pruning.
6. **WAL + PITR Archive Accounting:** Post-flush WAL files rotate into `data_dir/wal_archive/` for Point-in-Time Recovery. Both `wal_mib` (`wal/` + `wal_archive/`) and `total_db_incl_wal_mib` are reported explicitly alongside compact `.tseg` + `.tidx` + Merkle sizes.

### Verification

Record accepted rows, rejected records and the final stored population for each dataset. Retain raw results and query plans, the binary digest, transport, cache-hit deltas and cold versus warm procedure. Review [methodology](methodology.md) before comparing an additional engine.

### Limits

Hardware, input availability and authentication requirements depend on the selected sources.

### Not supported

A dataset download alone does not measure query performance.

---

## 6. Public TB / PB-Scale Real-World Dataset Catalog

Beyond the 3 bundled slices in `bench_real_world_datasets.py`, TrajectDB's ingestion pipelines map onto these open public datasets up to **10+ PB scale**. The runner does not download or ingest them; check each upstream license and access terms before use. Scales are as published upstream.

| Category | Dataset | Real-World Origin | Total Scale | Format | License | Access / Source |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Telemetry / Traces** | **Alibaba Cluster Trace Microservices v2022** | Alibaba Cloud prod (`40K+` nodes, `28K+` microservices, 13 days) | **`~2 TB`** compressed (`20M+` call graphs, billions of spans) | `.tar.gz` CSV | Alibaba Open | `github.com/alibaba/clusterdata` (`CallGraph_0.tar.gz`, `212.7 MiB`) |
| **Telemetry / Traces** | **Google Cluster Workload Traces 2019 (Borg)** | 8 Google Borg production cells | **`~2.4 TiB`** compressed | BigQuery / GCS JSON-PB | CC-BY | `github.com/google/cluster-data` |
| **Telemetry / Traces** | **GH Archive** | Public GitHub event timeline (2011–present) | **`100+ TB`** compressed (`~6–8 TB/yr`) | Hourly `.json.gz` | Public | `data.gharchive.org` |
| **Telemetry / Traces** | **Common Crawl** | Global web crawl archive | **`10+ PB`** cumulative | WARC / WET / Parquet | Common Crawl ToU | `s3://commoncrawl/` |
| **LLM Trajectories** | **`allenai/WildChat-1M`** | Real human–ChatGPT multi-turn logs (`7` models, `74` langs) | **`837,989`** chats (`3.36 GB` Parquet) | Parquet | ODC-By | `huggingface.co/datasets/allenai/WildChat-1M` |
| **LLM Trajectories** | **`nebius/SWE-agent-trajectories`** | Real SWE-agent coding traces with patches & evals | **`80,036`** trajectories (`1.11 GB` Parquet) | Parquet | CC-BY-4.0 | `huggingface.co/datasets/nebius/SWE-agent-trajectories` |
| **Robotics** | **`agibot-world/AgiBotWorld2026`** | Real AgiBot humanoid & manipulation trajectories | **`~17.5 TB`** (`>1M` trajectories, `2,976+` hrs) | LeRobot / HDF5 + MP4 | CC-BY-NC-SA-4.0 | `huggingface.co/datasets/agibot-world/AgiBotWorld2026` |
| **Robotics** | **Open X-Embodiment (OXE)** | 60+ real robotics datasets, 22 embodiments | **`~9 TB`** RLDS (`~2.4M` episodes) | RLDS (TFRecord) | Apache-2.0 | `gs://gresearch/robotics` |
| **Voice / LiveKit** | **`livekit/eot-bench-data`** | Official LiveKit human-to-agent voice turns (14 languages) | **`14,684`** rows (`3.96 GB` Parquet w/ 16 kHz audio & word timings) | Parquet | CC-BY-4.0 | `huggingface.co/datasets/livekit/eot-bench-data` |
| **Voice / Speech** | **`nvidia/Granary`** | Multilingual speech corpus | **`98.4M`** rows (`33.6 GB` Parquet) | Parquet | CC-BY-4.0 | `huggingface.co/datasets/nvidia/Granary` |

---

## 7. Additional Reproducible Suites

**Live Multimodal Lossless Codec HTTP Benchmark (FastCDC, Magic-Byte Bypass, `TI01`/`FD01`/`TD01`, `.thnsw` v3 `TV01`, Restart + `VERIFY INTEGRITY`):**

<!-- illustrative -->
```bash
python3 deploy/benchmarks/bench_lossless_codecs.py
```

**1M-Span Throughput, 50-Turn Merkle Dedup, 100k-Key Scale & Iceberg v2 Export ([`bench_v4_massive_scale.py`](https://github.com/future-agi/trajectdb/blob/main/deploy/benchmarks/bench_v4_massive_scale.py)):**

<!-- illustrative -->
```bash
python3 deploy/benchmarks/bench_v4_massive_scale.py
```

**Live 5-Process Multi-Node Chaos Soak (`3 → 4` Online Rebalance + 2× `SIGKILL` + Bit-Rot Injection, zero-lost-ack audit) ([`accelerated_endurance_soak.py`](https://github.com/future-agi/trajectdb/blob/main/deploy/benchmarks/accelerated_endurance_soak.py)):**

<!-- illustrative -->
```bash
python3 deploy/benchmarks/accelerated_endurance_soak.py --duration 90
```
