# Real-World Benchmarks & Public Dataset Handbook

Every benchmark in this handbook is **100% reproducible**, measured live end-to-end over real HTTP/1.1 + JSON sockets against the compiled release binary (`target/release/trajectdb`) with **SQL query-result caching explicitly bypassed** (`query_cache_hits_delta == 0` verified via `/api/v1/stats` on every run).

### Test Environment & Durable Configuration

| Parameter | Configuration |
| :--- | :--- |
| **Hardware & OS** | Apple Silicon (`arm64`, 18 CPUs, macOS, local NVMe) |
| **Binary** | `target/release/trajectdb` (`cargo build --locked --release`) |
| **Durability Mode** | Default durable WAL (`--wal-fsync-every 1`, `fsync` per write batch) |
| **Compression Profile** | `profile=balanced` (16 lossless pure-Rust codecs + BLAKE3 Merkle-DAG active) |
| **Query Caching** | Explicitly bypassed on every iteration (`query_cache_hits_delta == 0`) |
| **Transport** | Live HTTP/1.1 + JSON sockets (cold-start + warm steady-state P50 / P99) |

---

## 1. Verified Real-World Public Dataset Benchmarks (`718,238` Real Records)

`deploy/benchmarks/bench_real_world_datasets.py` downloads **three genuine, ungated public datasets** directly from upstream GitHub Releases and Hugging Face (verifying `Content-Length` + SHA-256, with **zero synthetic fallback**), ingests them into a clean release binary, and runs cache-bypassed queries (`query_cache_hits_delta == 0`).

### Run It Yourself

```bash
cargo build --locked --release

# Uses uv to provide pyarrow for Parquet decoding; caches downloads in /tmp/trajectdb_real_datasets/
uv run --python 3.12 --with pyarrow python3 deploy/benchmarks/bench_real_world_datasets.py
```

### Verified Upstream Datasets & Exact SHA-256 Digests

| # | Dataset | Upstream Public URL | Verified Bytes | Exact SHA-256 Digest |
| :---: | :--- | :--- | :---: | :--- |
| **1** | **Azure GitHub Copilot Coding Agent 2026** *(CC-BY)* | `https://github.com/Azure/AzurePublicDataset/releases/download/ghcp-coding-agent-2026/date.2026-06-06.tar.gz` | `124,247,983 B` (`118.49 MiB`) | `9546e3fd156d379e2420b8a0ada496ff507cf74aab32b9fc97bd1b6b353fa182` |
| **2** | **SWE-bench / SWE-smith Trajectories** *(MIT)* | `https://huggingface.co/datasets/SWE-bench/SWE-smith-trajectories/resolve/refs%2Fconvert%2Fparquet/default/tool/0004.parquet` | `77,754,558 B` (`74.15 MiB`) | `e41ffbd3f9d1571917ac5b9f4d0108ded4799d9776f597a054203467135a5715` |
| **3** | **LeRobot v3.0 DROID 1.0.1** *(Apache-2.0)* | `https://huggingface.co/datasets/lerobot/droid_1.0.1/resolve/main/data/chunk-000/file-000.parquet` | `104,049,711 B` (`99.23 MiB`) | `ed57b64db7a47ad9b0f4e210236c8ba77b22d70f6ba85e8fdb5e5319f32885e6` |

### Storage, Compression, Durable Ingest & Memory Breakdown

| Public Dataset (`cache_hits = 0`) | Records | Durable Ingest (`--wal-fsync-every 1`) | `.tseg` Columnar | `.tidx` FST Index | Merkle `chunks/` | Total Storage (`.tseg`+`.tidx`+Merkle) / Incl. WAL | Peak RSS (Flush / Final) |
| :--- | :---: | :--- | :---: | :---: | :---: | :--- | :---: |
| **1. Azure GHCP 2026** (`19` segs, `5,000` sessions, `19,337` turns) | **`313,642`** | **`27,723 /s`** (`11.31 s`, `19.9 MiB/s` JSON; flush `0.59 s`) | **`26.34 MiB`** (`43.3×` raw JSONL, `88.1 B/span`) | **`73.04 MiB`** | `0.00 MiB` | **`99.98 MiB`** (`11.41×` vs `1,140.37 MiB` raw JSONL, `2.25×` vs `224.71 MiB` JSON, `334.3 B/span`) / `234.10 MiB` incl. `125.93 MiB` WAL | `426.0 / 604.2 MiB` |
| **2. SWE-smith** (`6` segs, `3,012` trajectories, `533.99 MiB` text) | **`83,252`** | **`2,861 /s`** (`29.10 s`, `21.4 MiB/s` JSON; flush `2.03 s`) | **`10.84 MiB`** | **`166.24 MiB`** | **`43.01 MiB`** (`12.41×` / `91.94%` dedup: `740,629/759,722` refs, `91,334` chunks) | **`220.30 MiB`** (`2.83×` vs `623.37 MiB` JSON, `1.14×` vs `250.65 MiB` Parquet text, `2,774.8 B/span`) / `296.64 MiB` incl. `50.44 MiB` WAL | `1,002.8 / 1,002.8 MiB` |
| **3. LeRobot DROID 1.0.1** (`18` segs, `1,074` episodes + `2,606` SF) | **`321,344`** + `2,606` SF | **`34,052 /s`** spans (`9.44 s`, `29.9 MiB/s` JSON) + `290 /s` 1-frame SF POSTs (`8.98 s`; flush `0.57 s`) | **`30.59 MiB`** (`2.8×` 17-col Arrow, `100.1 B/frame`) | **`76.52 MiB`** | `0.08 MiB` | **`107.85 MiB`** (`eval_lsm 0.98 MiB`; `2.62×` vs `282.46 MiB` JSON, `351.9 B/frame`) / `304.92 MiB` incl. `178.53 MiB` WAL | `950.8 / 999.3 MiB` |

---

### 1A. Azure GitHub Copilot Coding Agent 2026 (`313,642` Spans, `19` Segments)

| QID | Query / Workload | Exact SQL / Endpoint | Index / Execution Path | Segments Pruned | Cold / **P50** / P99 | Rows |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| **T1** | Global Recent Spans (Top-50 DESC) | `SELECT trace_id, session_id, model, tool_name, duration_ms, start_ns FROM spans ORDER BY start_ns DESC LIMIT 50` | ZoneMap `start_ns` DESC + Top-K early stop | `17/19` (`89.5%`) | `8.14` / **`0.43 ms`** / `0.51 ms` | `50` |
| **T2** | Exact Real Session Lookup | `SELECT trace_id, span_id, model, tool_name, duration_ms FROM spans WHERE session_id = '<sample_session>' LIMIT 50` | `session_bloom` + Top-K early stop | `18/19` (`94.7%`) | `5.75` / **`0.35 ms`** / `0.46 ms` | `50` |
| **T3** | Exact Rare HTTP Status Attribute | `SELECT trace_id, session_id, model, attributes->'http.status_code' FROM spans WHERE attributes->'http.status_code' = 'RequestEntityTooLarge'` | `attr_val_bloom` + `SA02` typed subcolumn | `10/19` (`52.6%`) | `4.93` / **`0.30 ms`** / `0.41 ms` | `29` |
| **T4** | Partial Substring `ILIKE` + `CONTAINS` | `SELECT trace_id, tool_name, duration_ms FROM spans WHERE name ILIKE '%replace_string%' AND CONTAINS(tool_name, 'file') LIMIT 50` | `.tidx` FST postings + `trigram_bloom` | `18/19` (`94.7%`) | `4.66` / **`2.77 ms`** / `2.89 ms` | `50` |
| **T5** | Linear Regex (`~*`) on Rare Tool Attr | `SELECT trace_id, tool_name, attributes->>'tool.name' FROM spans WHERE attributes->>'tool.name' ~* '^tool_960e73fa'` | Literal trigram extraction + linear NFA regex | `3/19` (`15.8%`) | `9.59` / **`0.90 ms`** / `1.20 ms` | `36` |
| **T6** | Numeric Range (`BETWEEN` + Tokens + Cache%) | `SELECT COUNT(*), AVG(duration_ms), SUM(cache_read_tokens) FROM spans WHERE duration_ms BETWEEN 5000 AND 30000 AND input_tokens > 50000 AND attributes->'tokens.cached_pct' > 80.0` | Vectorized columnar + `SA02` ALP float scan | `0/19` (`0.0%`) | `7.49` / **`0.67 ms`** / `0.72 ms` | `1` |
| **T7** | Hourly Multi-Series Graph (HLL + P95 + Err%) | `SELECT toStartOfHour(start_ns) AS hr, model, COUNT(*), COUNT(DISTINCT trace_id), COUNT(DISTINCT session_id), P50(duration_ms), P95(duration_ms), COUNT_IF(status='ERROR')*100.0/COUNT(*), SUM(input_tokens), SUM(cache_read_tokens) FROM spans WHERE kind = 'LLM' GROUP BY hr, model ORDER BY hr ASC, calls DESC` | Parallel vectorized `GROUP BY` + HLL++ + DDSketch | `0/19` (`0.0%`) | `20.27` / **`14.80 ms`** / `17.47 ms` | `494` |
| **T8** | LLM Latency Histogram (`WIDTH_BUCKET` 10) | `SELECT WIDTH_BUCKET(duration_ms, 0, 20000, 10) AS bucket, COUNT(*) AS cnt FROM spans WHERE kind = 'LLM' GROUP BY 1 ORDER BY 1 ASC` | Vectorized L1 flat-array `WIDTH_BUCKET` | `0/19` (`0.0%`) | `1.85` / **`1.35 ms`** / `1.47 ms` | `11` |
| **T9a** | Columnar Traces Entity Rollup (Top-20) | `SELECT trace_id, session_id, span_count, start_ns, end_ns FROM traces ORDER BY span_count DESC LIMIT 20` | Columnar `traces` entity rollup | `0/19` (`0.0%`) | `84.55` / **`72.65 ms`** / `76.25 ms` | `20` |
| **T9b** | Columnar Sessions Entity Rollup (Top-20) | `SELECT session_id, trace_count, span_count FROM sessions ORDER BY span_count DESC LIMIT 20` | Columnar `sessions` entity rollup | `0/19` (`0.0%`) | `18.54` / **`15.50 ms`** / `16.57 ms` | `20` |
| **T9c** | Columnar Users Entity Rollup (Top-20) | `SELECT user_id, trace_count, session_count, span_count FROM users ORDER BY span_count DESC LIMIT 20` | Columnar `users` entity rollup | `0/19` (`0.0%`) | `35.51` / **`19.78 ms`** / `23.79 ms` | `20` |
| **T10** | Global `ANY_ATTR_CONTAINS` | `SELECT trace_id, model, attributes->'http.status_code' FROM spans WHERE ANY_ATTR_CONTAINS('RequestEntityTooLarge')` | `attr_trigram_bloom` + `.tidx` FST | `10/19` (`52.6%`) | `16.04` / **`13.93 ms`** / `14.41 ms` | `29` |
| **T11** | Trace Tree + Semantic Failure Clustering | `GET /api/v1/traces/<id>/tree` + `POST /api/v1/cluster` (`{"entity":"failures","k":5}`) | Trace Bloom + K-means failure clustering | — | Tree P50 **`6.02 ms`** (`35` spans) / Cluster **`547.47 ms`** (`5` clusters) | `35` / `5` |

---

### 1B. SWE-bench / SWE-smith Multi-Turn Coding Agent Trajectories (`83,252` Spans, `534.0 MiB` Text, `6` Segments)

| QID | Query / Workload | Exact SQL / Endpoint | Index / Execution Path | Segments Pruned | Cold / **P50** / P99 | Rows |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| **S1** | Exact Model + Resolved Filter | `SELECT trace_id, session_id, model, step_index FROM spans WHERE model = 'gpt-4o-2024-08-06' AND attributes->'resolved' = true LIMIT 50` | Dictionary-encoded `model` + `SA02` bool subcolumn | `5/6` (`83.3%`) | `3.53` / **`0.38 ms`** / `0.46 ms` | `50` |
| **S2** | Exact Rare Repo Attribute | `SELECT trace_id, session_id, model, attributes->'repo' FROM spans WHERE attributes->'repo' = 'pyca__pyopenssl' LIMIT 50` | `attr_val_bloom` + `SA02` typed subcolumn | `5/6` (`83.3%`) | `3.36` / **`0.43 ms`** / `0.62 ms` | `50` |
| **S3** | Partial Substring `ILIKE` + `CONTAINS` | `SELECT trace_id, session_id, model FROM spans WHERE session_id ILIKE '%charset_normalizer%' AND CONTAINS(attributes->'repo', 'charset') LIMIT 50` | `.tidx` FST postings + `attr_trigram_bloom` | `5/6` (`83.3%`) | `4.32` / **`2.41 ms`** / `3.05 ms` | `50` |
| **S4** | Linear Regex (`~*`) on Instance ID Attr | `SELECT trace_id, model, attributes->>'instance_id' FROM spans WHERE attributes->>'instance_id' ~* 'pdfplumber\|exceptiongroup' LIMIT 50` | Trigram filter + linear NFA regex | `5/6` (`83.3%`) | `7.84` / **`1.15 ms`** / `1.79 ms` | `50` |
| **S5** | Numeric Range (`step_index` + `patch_bytes`) | `SELECT COUNT(*), AVG(attributes->'patch_bytes'), MAX(input_tokens) FROM spans WHERE step_index BETWEEN 10 AND 40 AND attributes->'patch_bytes' > 2000 AND input_tokens > 1000` | Vectorized columnar + `SA02` numeric scan | `0/6` (`0.0%`) | `3.69` / **`0.68 ms`** / `0.99 ms` | `1` |
| **S6** | Multi-Series Model × Kind Rollup | `SELECT model, kind, COUNT(*), COUNT(DISTINCT trace_id), COUNT(DISTINCT user_id), P50(input_tokens), P95(input_tokens), COUNT_IF(status='ERROR')*100.0/COUNT(*) FROM spans GROUP BY model, kind ORDER BY turns DESC` | Vectorized `GROUP BY` + HLL++ + DDSketch | `0/6` (`0.0%`) | `10.85` / **`4.98 ms`** / `5.32 ms` | `4` |
| **S7a** | Columnar Traces + Child Repo Attr Filter | `SELECT trace_id, user_id, span_count FROM traces WHERE attributes->'repo' = 'davidhalter__parso' ORDER BY span_count DESC LIMIT 20` | Columnar `traces` rollup + child attr pushdown | `0/6` (`0.0%`) | `13.57` / **`9.37 ms`** / `10.15 ms` | `12` |
| **S7b** | Columnar Users (Repo Org) Rollup Top-20 | `SELECT user_id, trace_count, session_count, span_count FROM users ORDER BY span_count DESC LIMIT 20` | Columnar `users` entity rollup | `0/6` (`0.0%`) | `5.73` / **`2.87 ms`** / `3.12 ms` | `20` |
| **S7c** | Columnar Sessions (Task Instance) Rollup | `SELECT session_id, user_id, trace_count, span_count FROM sessions ORDER BY span_count DESC LIMIT 20` | Columnar `sessions` entity rollup | `0/6` (`0.0%`) | `14.74` / **`9.62 ms`** / `11.90 ms` | `20` |
| **S8** | Global `ANY_ATTR_CONTAINS` | `SELECT trace_id, model, attributes->'repo' FROM spans WHERE ANY_ATTR_CONTAINS('pyopenssl') LIMIT 50` | `attr_trigram_bloom` + `.tidx` FST | `5/6` (`83.3%`) | `5.53` / **`2.21 ms`** / `2.62 ms` | `50` |
| **S9a** | Trace-Scoped `SEARCH_TEXT` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE trace_id = '<sample_tid>' AND SEARCH_TEXT('UnicodeDecodeError') LIMIT 20` | `trace_bloom` + `.tidx` FST row-ID jump | `5/6` (`83.3%`) | `5.42` / **`2.20 ms`** / `2.94 ms` | `1` |
| **S9b** | High-Frequency `SEARCH_TEXT('import')` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE SEARCH_TEXT('import') LIMIT 10` | `.tidx` FST posting intersection + early stop | `0/6` (`0.0%`) | `47.48` / **`26.69 ms`** / `28.33 ms` | `10` |
| **S9c** | Repo-Scoped `SEARCH_TEXT('UnicodeDecodeError')` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE attributes->'repo' = 'jawah__charset_normalizer' AND SEARCH_TEXT('UnicodeDecodeError') LIMIT 50` | `attr_val_bloom` + `.tidx` FST row-ID jump | `1/6` (`16.7%`) | `15.68` / **`11.86 ms`** / `17.53 ms` | `18` |
| **S9d** | **Global Unfiltered `SEARCH_TEXT('UnicodeDecodeError')`** (`534 MiB` text) | `SELECT trace_id, session_id, model, step_index FROM spans WHERE SEARCH_TEXT('UnicodeDecodeError') LIMIT 50` | **`.tidx` FST + 128-row FOR bitpacked row-ID jump** | `1/6` (`16.7%`) + FST row-ID jump | `24.00` / **`11.32 ms`** / `15.71 ms` | `50` |
| **S10** | Trajectory Tree + Unresolved Clustering | `GET /api/v1/traces/<id>/tree` + `POST /api/v1/cluster` (`{"entity":"failures","k":5}`) | Trace Bloom + K-means failure clustering | — | Tree P50 **`5.58 ms`** (`19` spans) / Cluster **`662.08 ms`** (`5` clusters) | `19` / `5` |

---

### 1C. LeRobot v3.0 DROID 1.0.1 Robotics Trajectories (`321,344` Frames + `2,606` Native `SensorFrame`s, `18` Segments)

| QID | Query / Workload | Exact SQL / Endpoint | Index / Execution Path | Segments Pruned | Cold / **P50** / P99 | Rows |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| **R1** | Exact Robotics Lab Search | `SELECT trace_id, user_id, step_index, attributes->'ee_z' FROM spans WHERE model = 'PennPAL lab' LIMIT 50` | Dictionary-encoded `model` + early stop | `17/18` (`94.4%`) | `4.23` / **`0.38 ms`** / `0.42 ms` | `50` |
| **R2** | Exact Teleoperator Search | `SELECT trace_id, model, step_index, attributes->'gripper_pos' FROM spans WHERE user_id = 'ah6fcd56' LIMIT 50` | `user_bloom` + early stop | `17/18` (`94.4%`) | `6.08` / **`0.34 ms`** / `0.55 ms` | `50` |
| **R3** | Partial Substring `ILIKE` + `CONTAINS` | `SELECT trace_id, model, user_id FROM spans WHERE attributes->'building' ILIKE '%Mila%' AND CONTAINS(model, 'Kitchen') LIMIT 50` | `attr_trigram_bloom` + `.tidx` FST | `17/18` (`94.4%`) | `3.75` / **`0.70 ms`** / `0.81 ms` | `50` |
| **R4** | Linear Regex (`~*`) on Lab Building Attr | `SELECT trace_id, model, attributes->>'building' FROM spans WHERE attributes->>'building' ~* '^Bayes.*Kitchen' LIMIT 50` | Trigram filter + linear NFA regex | `17/18` (`94.4%`) | `1.46` / **`0.63 ms`** / `0.73 ms` | `50` |
| **R5** | 3D Kinematics + Gripper + Reward | `SELECT COUNT(*), AVG(attributes->'ee_z'), MAX(attributes->'gripper_pos') FROM spans WHERE attributes->'ee_z' BETWEEN 0.40 AND 0.65 AND attributes->'gripper_pos' > 0.5 AND attributes->'reward' > 0.0` | `SA02` ALP float subcolumns + vectorized SIMD scan | `0/18` (`0.0%`) | `1.71` / **`0.79 ms`** / `0.89 ms` | `1` |
| **R6** | Multi-Series Lab Fleet Rollup | `SELECT model AS lab, COUNT(*), COUNT(DISTINCT trace_id), COUNT(DISTINCT user_id), AVG(attributes->'ee_z'), P95(step_index), COUNT_IF(status='OK')*100.0/COUNT(*) FROM spans GROUP BY model ORDER BY frames DESC LIMIT 15` | Vectorized `GROUP BY` + HLL++ + DDSketch | `0/18` (`0.0%`) | `19.46` / **`11.76 ms`** / `13.62 ms` | `15` |
| **R7a** | Episode Step Histogram (`WIDTH_BUCKET` 10) | `SELECT WIDTH_BUCKET(step_index, 0, 1000, 10) AS bucket, COUNT(*) AS frames FROM spans GROUP BY 1 ORDER BY 1 ASC` | Vectorized L1 flat-array `WIDTH_BUCKET` | `0/18` (`0.0%`) | `6.65` / **`2.14 ms`** / `2.24 ms` | `11` |
| **R7b** | Joint-0 Angle Histogram (`Gates` Lab) | `SELECT WIDTH_BUCKET(attributes->'j0', -2.5, 2.5, 10) AS bucket, COUNT(*) AS frames FROM spans WHERE model = 'Gates' GROUP BY 1 ORDER BY 1 ASC` | Vectorized L1 shredded float `WIDTH_BUCKET` | `0/18` (`0.0%`) | `7.39` / **`0.69 ms`** / `0.90 ms` | `9` |
| **R7c** | Global 321K Joint-0 `WIDTH_BUCKET(-3,3,12)` | `SELECT WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 12) AS bucket, COUNT(*) AS frames FROM spans GROUP BY 1 ORDER BY 1 ASC` | Vectorized L1 shredded float `WIDTH_BUCKET` | `0/18` (`0.0%`) | `4.70` / **`0.89 ms`** / `1.08 ms` | `10` |
| **R8a** | Columnar Episode (`traces`) Rollup Top-20 | `SELECT trace_id, user_id, span_count FROM traces ORDER BY span_count DESC LIMIT 20` | Columnar `traces` entity rollup | `0/18` (`0.0%`) | `13.69` / **`5.62 ms`** / `6.56 ms` | `20` |
| **R8b** | Columnar Teleoperator (`users`) Rollup Top-20 | `SELECT user_id, trace_count, session_count, span_count FROM users ORDER BY span_count DESC LIMIT 20` | Columnar `users` entity rollup | `0/18` (`0.0%`) | `10.19` / **`4.88 ms`** / `5.10 ms` | `20` |
| **R8c** | Columnar Episode `sessions` Rollup Top-20 | `SELECT session_id, user_id, trace_count, span_count FROM sessions ORDER BY span_count DESC LIMIT 20` | Columnar `sessions` entity rollup | `0/18` (`0.0%`) | `7.54` / **`5.42 ms`** / `8.82 ms` | `20` |
| **R9** | Global `ANY_ATTR_CONTAINS('PennPAL')` | `SELECT trace_id, model, user_id FROM spans WHERE ANY_ATTR_CONTAINS('PennPAL') LIMIT 50` | `attr_trigram_bloom` + `.tidx` FST | `17/18` (`94.4%`) | `14.38` / **`11.66 ms`** / `11.89 ms` | `50` |
| **R10a** | Payload `CONTAINS(output_text, 'windowsill')` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE CONTAINS(output_text, 'windowsill') LIMIT 50` | `.tidx` FST postings + row-ID jump | `17/18` (`94.4%`) | `8.34` / **`2.81 ms`** / `3.14 ms` | `50` |
| **R10b** | Global Unfiltered `SEARCH_TEXT('windowsill')` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE SEARCH_TEXT('windowsill') LIMIT 50` | **`.tidx` FST segment pruning + row-ID jump** | **`17/18` (`94.4%`)** | `5.19` / **`3.46 ms`** / `4.64 ms` | `50` |
| **R10c** | Payload `CONTAINS(output_text, 'dishwasher')` | `SELECT trace_id, session_id, model, step_index FROM spans WHERE CONTAINS(output_text, 'dishwasher') LIMIT 50` | `.tidx` FST postings + row-ID jump | `15/18` (`83.3%`) | `5.51` / **`2.28 ms`** / `2.61 ms` | `50` |
| **R11a** | Native `sensor_frames` Episode Summary | `SELECT episode_id, COUNT(*), MAX(step_index), SUM(reward) FROM sensor_frames GROUP BY episode_id ORDER BY frames DESC` | Native `sensor_frames` table scan + `GROUP BY` | `0/18` (`0.0%`) | `21.35` / **`18.78 ms`** / `22.05 ms` | `11` |
| **R11b** | Native `sensor_frames` Point Episode Filter | `SELECT frame_id, episode_id, step_index, reward FROM sensor_frames WHERE episode_id = 'droid_ep_00000' AND step_index BETWEEN 0 AND 100` | Native `sensor_frames` episode & step filter | `0/18` (`0.0%`) | `24.05` / **`19.02 ms`** / `23.80 ms` | `101` |
| **R12** | LeRobot v3 Export + Failed Episode Cluster | `GET /api/v1/robotics/episodes/<id>/lerobot` + `POST /api/v1/cluster` (`{"entity":"failures","k":5}`) | Native LeRobot RLDS v3 exporter + K-means | — | Export P50 **`18.94 ms`** (`167` frames) / Cluster **`1,511.91 ms`** (`5` clusters) | `167` / `5` |

> **Measured Architectural Tradeoffs:**
> 1. **Durable WAL Default (`--wal-fsync-every 1`):** Batch span ingestion sustains `27,723 /s` (GHCP) and `34,052 /s` (DROID) because each `200–1,000`-span batch amortizes a single WAL `fsync`. Single-record `POST /api/v1/robotics/frames` (`SensorFrame`) measures `290 /s` (`~3.4 ms` per APFS `fsync` per single-frame POST); batch ingestion or `--wal-fsync-every N` raises single-record ingest throughput when relaxed durability is acceptable.
> 2. **`.tidx` FST Storage Footprint:** Row-ID-aligned `.tidx` FST inverted indexes deliver `11.32 ms` global full-corpus `SEARCH_TEXT` on `534 MiB` of coding-agent transcripts and `3.46 ms` across `321,344` robot frames, occupying `73.04 / 166.24 / 76.52 MiB` across GHCP / SWE-smith / DROID (indexing every word & 3-gram across deduplicated 10-message prefixes on SWE-smith and stringified numeric attributes on DROID), while core `.tseg` + Merkle footprints remain compact (`26.34 / 53.85 / 30.67 MiB`).
> 3. **High-Frequency Token Intersection:** Very common tokens (e.g., `S9b` `SEARCH_TEXT('import')` at `26.69 ms` P50, `T4` at `2.77 ms`, `S3` at `2.41 ms`) traverse dense FST posting lists, while point lookups, exact attribute filters, linear regexes, and numeric scans run sub-millisecond (`T1–T6`: `0.30–0.90 ms`, `S1–S5`: `0.38–1.15 ms`, `R1–R5`: `0.34–0.79 ms`).

---

## 2. 22-Query Multi-Tenant Production Matrix (`1× → 10× → 100×` = `5,000,000` Spans)

Replays a multi-tenant enterprise telemetry workload (`12+` nested `fi.*`/`gen_ai.*`/`customer.*` attributes per span, up to **1,000 enterprise projects, 100,000 end-users, 1,000,000 traces, and 25,000 late-arriving eval scores**) across all **22 production query classes (`Q1–Q22`)**:

```bash
cargo build --locked --release
python3 deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py --scales 1x,10x,100x
```

### Scale-Out Storage, Throughput & Memory Summary

| Tier | Spans | Projects / Scores | Sustained Ingest (16 writers) | `.tseg` Disk (vs Raw JSON) | Bytes / Span | Segments | Peak RSS (Flush / Final) |
| :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: |
| **`1×`** | `48,000` | `50` / `2,000` | `56,964 /s` | `3.10 MiB` (`12.0×` vs `37.2 MiB`) | `67.8 B` | `3` | `253.9 / 273.8 MiB` |
| **`10×`** | `496,000` | `500` / `10,000` | `61,182 /s` | `37.77 MiB` (`10.2×` vs `384.6 MiB`) | `79.8 B` | `30` | `802.5 / 897.8 MiB` |
| **`100×` (`5M`)** | **`5,000,000`** | **`1,000` / `25,000`** | **`62,460 /s`** (`80.05 s`) | **`391.36 MiB`** (**`9.9×`** vs `3,878.0 MiB`) | **`82.1 B`** | **`291`** | **`675.5 / 1,431.2 MiB`** |

### All 22 Production Query Latencies (SQL Cache Bypassed)

| Query | Workload Class | `1×` P50 / P99 | `10×` P50 / P99 (Pruned) | `100×` (`5M`) Cold / **P50** / P99 (Pruned) |
| :--- | :--- | :---: | :---: | :---: |
| **Q1** | Global Paginated Top-50 (`ORDER BY start_ns DESC LIMIT 50`) | `0.35 / 0.41 ms` | `0.31 / 0.39 ms` (`96.6%`) | `3.86` / **`0.67 ms`** / `0.89 ms` (**`99.7%`**) |
| **Q2** | Single-Tenant Top-50 (`proj_0042`) | `0.27 / 0.30 ms` | `0.44 / 0.53 ms` (`24.1%`) | `30.29` / **`2.26 ms`** / `3.47 ms` (`84.9%`) |
| **Q3** | Deep Offset Pagination (`OFFSET 200 LIMIT 50`) | `0.35 / 0.42 ms` | `0.58 / 0.77 ms` (`0.0%`) | `87.68` / **`21.52 ms`** / `44.56 ms` (`21.3%`) |
| **Q4** | Exact Shredded Attribute (`attr_val_bloom`) | `0.15 / 0.19 ms` | `0.18 / 0.23 ms` (`96.6%`) | `6.83` / **`0.62 ms`** / `0.71 ms` (**`99.7%`**) |
| **Q5** | Nested ALP Float Attr + Cost (`temperature > 0.7 AND cost > 0.005`) | `0.33 / 0.49 ms` | `0.49 / 0.50 ms` (`0.0%`) | `41.88` / **`2.48 ms`** / `4.07 ms` (`2.1%`) |
| **Q6** | Attribute Substring `ILIKE` (`attr_trigram_bloom`) | `0.38 / 0.48 ms` | `0.38 / 0.47 ms` (`96.6%`) | `2.51` / **`0.77 ms`** / `0.89 ms` (**`99.7%`**) |
| **Q7** | Exact End-User Lookup (`user_bloom`) | `0.26 / 0.32 ms` | `0.20 / 0.22 ms` (`89.7%`) | `8.54` / **`0.77 ms`** / `0.98 ms` (`95.5%`) |
| **Q8** | End-User Substring `ILIKE` (`trigram_bloom`) | `1.71 / 1.84 ms` | `1.48 / 1.61 ms` (`96.6%`) | `7.91` / **`1.88 ms`** / `2.61 ms` (**`99.7%`**) |
| **Q9** | Span Name Substring `ILIKE` (`trigram_bloom`) | `0.16 / 0.19 ms` | `0.16 / 0.24 ms` (`96.6%`) | `0.98` / **`0.58 ms`** / `0.89 ms` (**`99.7%`**) |
| **Q10** | Multi-Model `IN (...)` Tenant `GROUP BY model` | `0.35 / 0.48 ms` | `0.42 / 0.46 ms` (`0.0%`) | `13.13` / **`2.23 ms`** / `2.71 ms` (`2.1%`) |
| **Q11** | Global Full-Fleet Rollup (`GROUP BY model`, 5M rows) | `0.57 / 0.61 ms` | `1.34 / 1.48 ms` (`0.0%`) | `14.43` / **`9.89 ms`** / `10.46 ms` (`0.0%`) |
| **Q12** | Global `O(1)` ZoneMap KPI (`COUNT, MIN/MAX`) | `0.25 / 0.30 ms` | `0.29 / 0.42 ms` (`0.0%`) | `1.20` / **`0.68 ms`** / `0.84 ms` (`0.0%`) |
| **Q13** | Single Trace Tree (`GET /api/v1/traces/<id>/tree`, 5 spans) | `6.21 / 6.29 ms` | `6.13 / 6.39 ms` | `7.14` / **`6.09 ms`** / `6.54 ms` |
| **Q14** | Late Eval Scores Rollup (`FROM scores GROUP BY name`) | `4.14 / 4.49 ms` | `21.37 / 21.96 ms` | `105.85` / **`57.77 ms`** / `68.99 ms` |
| **Q15** | Autocomplete / CH HTTP / Tenant RLS (`0` leaks) | `4.87 / 5.56 / 6.51 ms` | `4.48 / 5.06 / 6.13 ms` | **`6.80 / 4.86 / 7.16 ms`** (`leaks = 0`) |
| **Q16** | Hourly Multi-Series Graph (`DATE_TRUNC` + HLL++ + P95 + Err%) | `0.53 / 0.63 ms` | `0.74 / 0.77 ms` (`0.0%`) | `27.92` / **`23.21 ms`** / `24.66 ms` (`90` rows) |
| **Q17** | Latency Histogram (`WIDTH_BUCKET`) | `0.32 / 0.43 ms` | `0.38 / 0.54 ms` (`0.0%`) | `9.00` / **`0.87 ms`** / `1.10 ms` (`2.1%`) |
| **Q18** | Linear-Time Regex (`~*`) + `ANY_ATTR_CONTAINS` | `10.46 / 11.74 ms` | `11.95 / 12.21 ms` (`96.6%`) | `12.22` / **`7.38 ms`** / `8.36 ms` (**`99.7%`**) |
| **Q19** | Eval Semi-Join (`trace_id IN (SELECT ... FROM scores)`) | `4.57 / 4.82 ms` | `19.73 / 20.12 ms` (`79.3%`) | `60.94` / **`53.25 ms`** / `60.95 ms` (`82.8%`) |
| **Q20** | Columnar `traces` Rollup + Child-Attr (RLS) | `6.28 / 6.34 ms` | `6.13 / 6.45 ms` | `50.67` / **`50.74 ms`** / `77.56 ms` |
| **Q21** | Columnar `users` Top-20 Spend (RLS) | `6.26 / 6.42 ms` | `6.14 / 6.54 ms` | `77.28` / **`45.05 ms`** / `47.75 ms` |
| **Q22** | Attribute Values Dict / RLS Entity Clustering | `6.07 / 110.97 ms` | `6.23 / 1,117.89 ms` | **`6.08 ms`** / `1,199.02 ms` |

---

## 3. 60-Second 3-Shard `SIGKILL` Multi-Node Chaos/Soak Oracle Harness (`deploy/chaos/chaos_soak_runner.py`)

Runs 4 live OS processes (3 storage shards + Coordinator) under continuous concurrent writes, Q1–Q22 analytical SQL reads, live compactions, and repeated **`SIGKILL` (`kill -9`)** crashes, verified against an indexed external **SQLite write oracle** plus per-shard `VERIFY INTEGRITY`:

```bash
python3 deploy/chaos/chaos_soak_runner.py \
  --binary target/release/trajectdb \
  --duration-secs 60 \
  --shards 3 \
  --kill-interval-secs 12 \
  --report /tmp/trajectdb_real_datasets/chaos_soak_60s.json
```

| Chaos & Endurance Dimension (`chaos_soak_runner.py`) | Verified Measured Result |
| :--- | :--- |
| **Overall Verdict & Wall-Clock Time** | **`PASS`** (`failures = []`, `elapsed_secs = 64.5 s`; post-soak flush + 130K-span SQLite audit + 3-shard `VERIFY INTEGRITY` completed in **`4.5 s`**) |
| **Zero-Loss Durability (External SQLite Oracle)** | `acked_spans = 118,740` (`29,784` traces) / `observed_spans = 130,118` (`32,532` traces, per-shard `[34,224, 45,610, 50,284]`) -> **`0` lost spans, `0` lost traces** |
| **Active `SIGKILL` Crashes & Live Compactions** | **`4` live `SIGKILL`s** (`shard-0` @ 12.7s recovered in `59.1 ms`, `shard-1` @ 25.9s in `922.7 ms`, `shard-2` @ 39.8s in `1,674.7 ms`, `shard-0` @ 54.6s in `1,572.1 ms`) + **`7` live compactions** |
| **Deep Integrity Scrub (`VERIFY INTEGRITY`)** | **`all_shards_healthy = true`**, **`corruptions = 0`** across shards `0, 1, 2` |
| **Concurrent Analytical SQL During Active `SIGKILL`s** | `1,954` successful SQL queries: **`12.17 ms` P50** / `94.32 ms` P95 / `153.88 ms` P99 (`5,937` acked write batches) |
| **Bounded RSS Across All 4 Processes** | **`bounded = true`**: `cold_start = 146.1 MiB`, `post_warmup_baseline = 337.2 MiB` @ 15s, **`peak = 1,067.9 MiB`**, **`final = 1,062.6 MiB`** (`<= 1,685.8 MiB` ceiling) |

---

## 4. Live Multimodal Lossless Codec HTTP Benchmark (`bench_lossless_codecs.py`)

Exercises the live HTTP APIs (`/api/v1/blobs`, `/api/v1/media/image`, `/api/v1/spans/batch`, `/api/v1/stats`) against the compiled release server (`profile=balanced`), verifying **100% SHA-256 bit-exact round-trips** before and after a full cold server restart plus `VERIFY INTEGRITY`:

```bash
python3 deploy/benchmarks/bench_lossless_codecs.py
```

| Endpoint & Workload (`profile=balanced`, 100% SHA-256 Bit-Exact) | Format / Codec | Raw Bytes | Stored Bytes | Ratio / Dedup | PUT / GET |
| :--- | :--- | :---: | :---: | :--- | :---: |
| `/api/v1/blobs` — Valid 256×256 PNG (zlib `IDAT`) | `png` (magic `Raw` bypass, 1 chunk) | `4,279 B` | `4,441 B` | `0.96×` (`0` CPU re-compress) | `3.54 / 4.98 ms` |
| `/api/v1/blobs` — Valid 32 KiB JFIF JPEG | `jpeg` (magic `Raw` bypass, 2 chunks) | `32,768 B` | `33,019 B` | `0.99×` (`0` CPU re-compress) | `6.37 / 5.77 ms` |
| `/api/v1/blobs` — FastCDC 256 KiB Binary (orig) | `unknown` (`FM01`, 14 chunks) | `262,144 B` | `263,463 B` | `0.99×` | `17.95 / 6.32 ms` |
| `/api/v1/blobs` — **FastCDC 256 KiB + 37 B Prefix Shift** | `unknown` (`FM01`, **13/14 chunks deduped**) | `262,181 B` | **`18,254 B`** | **`14.36×` (`92.9%` dedup)** | `8.51 / 2.43 ms` |
| `/api/v1/blobs` — 256 KiB Structured JSON Trace Log | `unknown` (`FM01` + `TC01`, 4 chunks) | `262,144 B` | **`9,029 B`** | **`29.03×`** | `10.40 / 1.34 ms` |
| `/api/v1/media/image` — 256×256 `rgba8` UI Keyframe | `ti01_lz_rans` (`is_delta=false`) | `262,144 B` | **`5,560 B`** | **`47.15×`** | `9.12 / 2.53 ms` |
| `/api/v1/media/image` — **256×256 `rgba8` +3% Next Frame (Delta 1)** | `fd01_td01_lz_rans` (`is_delta=true`) | `262,144 B` | **`509 B`** | **`515.02×`** | `16.26 / 6.92 ms` |
| `/api/v1/media/image` — Chained `rgba8` +2% Frames (Deltas 2 / 3 / 4) | `fd01_td01_lz_rans` (`is_delta=true`) | `262,144 B` | **`429 / 541 / 265 B`** | **`484.6× – 989.2×`** | `15.9–26.4 / 6.7–7.8 ms` |
| `/api/v1/media/image` — 256×256 `rgb8` Camera Frame | `ti01_lz_rans` (`is_delta=false`) | `196,608 B` | **`2,362 B`** | **`83.24×`** | `5.98 / 4.27 ms` |
| `/api/v1/media/image` — 256×256 `gray16` Robotics Depth Map | `ti01_lz_rans` (`is_delta=false`) | `131,072 B` | **`2,009 B`** | **`65.24×`** | `5.84 / 4.85 ms` |
| `/api/v1/spans/batch` — 256 × 128-dim `f32` Vectors (`.thnsw` v3) | `THN3` + `TV01` (bit-exact IEEE-754) | `131,072 B` | **`113,354 B`** | **`1.16×`** (100% bit-exact) | flushed to `.thnsw` |

- **Live `/api/v1/stats` telemetry:** `compression_profile = "balanced"`, all 16 `supported_codecs` active, `merkle_dedup_ratio = 7.235×`, `vector_raw_bytes = 131072`, `vector_compressed_bytes = 113354`.
- **Cold Server Restart + `VERIFY INTEGRITY`:** `5/5` blobs + `7/7` images (including the 4-hop `FD01`/`TD01` chain) recovered **100% SHA-256 bit-exact** after a full server restart; `VERIFY INTEGRITY` returned `healthy = true, corruptions = 0, chunks_blake3 = 34, segments = 1` in **`39.70 ms`**.

---

## 5. Radical Transparency & Methodology Notes

We publish every methodological nuance explicitly alongside our measurements:

1. **Zero Cache Hits Verified:** Every SQL iteration appends a unique `-- {qid}_{i}_{nonce}` comment (changing the `query_cache` key in `src/engine.rs`) and asserts `query_cache_hits_delta == 0` via `/api/v1/stats` across all runs.
2. **DROID Column Projection Ratio:** On Dataset 3 (DROID 1.0.1), the `.tseg` ingest projects **17 Parquet columns** (`85.87 MiB` uncompressed Arrow -> `30.59 MiB` `.tseg` + `0.08 MiB` Merkle = **`2.80×`** vs Arrow / **`9.21×`** vs ingested JSON). The `99.23 MiB` upstream Parquet file contains additional non-projected columns, so we explicitly cite `2.8×` vs 17-column Arrow rather than claiming an apples-to-oranges comparison against the full Parquet schema.
3. **SWE-smith Field Normalization:** Because upstream `SWE-smith` Parquet rows omit per-turn wall-clock timestamps and exact tokenizer counts, the harness assigns monotonic synthetic timestamps and `chars // 4` token estimates, capping each ingested prefix window at `10` messages / `1,024 B` per message (still generating `533.99 MiB` of real multi-turn conversation text deduplicated `12.41×` by the `TC01` BLAKE3 Merkle-DAG).
4. **DROID Native `SensorFrame` Absent Hardware Fields:** Upstream DROID tabular Parquet omits robot battery, thermal sensor, VLA inference latency, and the 7th quaternion element of `ee_pose`; those absent fields use fixed placeholder constants during `SensorFrame` ingestion.
5. **Early-Stop vs. Pure Bloom/Trigram/FST Pruning:** On `LIMIT 50` queries, reported `segments_pruned` includes both Bloom/ZoneMap/FST skips and Top-K early-stop skips. Pure Bloom/trigram/FST pruning (with zero early-stop assistance) is directly proven by **`T3` (`52.6%`)**, **`T10` (`52.6%`)**, **`R10a` (`94.4%`)**, **`R10b` (`94.4%`)**, and **`R10c` (`83.3%`)**.
6. **WAL + PITR Archive Accounting:** Post-flush WAL files rotate into `data_dir/wal_archive/` for Point-in-Time Recovery. Both `wal_mib` (`wal/` + `wal_archive/`) and `total_db_incl_wal_mib` are reported explicitly alongside compact `.tseg` + `.tidx` + Merkle sizes.

---

## 6. Public TB / PB-Scale Real-World Dataset Catalog

Beyond the 3 bundled slices in `bench_real_world_datasets.py`, TrajectDB's ingestion pipelines directly map onto these open, ungated public datasets up to **10+ PB scale**:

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

- **Live Multimodal Lossless Codec HTTP Benchmark (FastCDC, Magic-Byte Bypass, `TI01`/`FD01`/`TD01`, `.thnsw` v3 `TV01`, Restart + `VERIFY INTEGRITY`):**
  ```bash
  python3 deploy/benchmarks/bench_lossless_codecs.py
  ```
- **1M-Span Throughput, 50-Turn Merkle Dedup (`24.99×`), 100k-Key Scale & Iceberg v2 (`314k rows/s`):**
  ```bash
  python3 deploy/benchmarks/bench_v4_massive_scale.py
  ```
- **Live 5-Process Multi-Node Chaos Soak (`3 → 4` Online Rebalance + 2× `SIGKILL` + Bit-Rot Injection, `0` Lost Acks):**
  ```bash
  python3 deploy/benchmarks/accelerated_endurance_soak.py --duration 90
  ```
