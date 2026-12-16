# TrajectDB Distributed 10,000-Query Benchmark Report

- **Generated (UTC):** `2026-12-03T01:02:37.646885+00:00`
- **Coordinator HTTP:** `http://127.0.0.1:8080` | **Native TCP:** `127.0.0.1:9000`
- **Protocol Mode:** `both` (LZ4 enabled: `True`)
- **Concurrency:** `32` workers | **Corpus Size:** `10,000` distinct queries
- **Data-Layout Fitness Verdict:** **ATTENTION (10 FAMILIES EXCEEDED SLO)**

## 1. Executive Summary

| Pass | Queries | Elapsed (s) | QPS | Error % | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) | Avg Rows |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cold / Uncached Pass | 1,000 | 76.60 | 13.1 | 0.000% | 5.46 | 280.68 | 1096.39 | 8926.77 | 19.8 |
| Concurrent 10k Pass (32w) | 10,000 | 511.46 | 19.6 | 0.140% | 25.05 | 10287.75 | 19073.92 | 56428.61 | 23.6 |

## 2. Per-Family Latency & Data-Layout Fitness (10,000-Query Concurrent Pass)

| Query Family | Count | Err % | Avg Rows | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) | SLO P95 (ms) | Fitness |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `agent_graph_and_trajectory` | 600 | 0.00% | 48.7 | 103.89 | 11934.74 | 20818.00 | 44961.60 | 100 | **FAIL** |
| `dashboard` | 1,200 | 0.00% | 21.8 | 17.12 | 76.56 | 241.12 | 30044.44 | 250 | PASS |
| `eval_and_monitor_metrics` | 800 | 0.00% | 9.3 | 13.35 | 158.11 | 397.33 | 30033.42 | 250 | PASS |
| `filters_fulltext` | 1,000 | 0.20% | 29.2 | 8191.34 | 20498.43 | 25399.96 | 45772.58 | 100 | **FAIL** |
| `filters_shredded_attrs` | 800 | 0.38% | 35.8 | 20.25 | 539.84 | 1515.21 | 26623.61 | 100 | **FAIL** |
| `multi_tenant_and_cross_shard` | 400 | 1.75% | 18.7 | 17.89 | 2393.41 | 28410.00 | 56428.61 | 250 | **FAIL** |
| `semantic_hybrid_search` | 400 | 0.00% | 5.3 | 6417.35 | 15463.99 | 20011.35 | 22411.27 | 100 | **FAIL** |
| `sessions` | 800 | 0.00% | 20.8 | 23.80 | 998.36 | 3033.51 | 7955.25 | 100 | **FAIL** |
| `span_list` | 1,200 | 0.08% | 32.1 | 16.47 | 131.46 | 367.74 | 1036.66 | 100 | **FAIL** |
| `trace_list_detail` | 1,200 | 0.08% | 16.6 | 13.16 | 632.97 | 2077.17 | 8195.02 | 100 | **FAIL** |
| `usage_hub_voice_catalog` | 1,000 | 0.00% | 20.4 | 40.98 | 500.57 | 1864.41 | 28133.77 | 100 | **FAIL** |
| `users` | 600 | 0.00% | 17.4 | 18.44 | 403.55 | 3192.74 | 6111.41 | 100 | **FAIL** |

## 3. Multi-Tenant Skew & Isolation (Elephant vs Large vs Small vs Global)

| Tenant Tier | Count | Err % | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) | Avg Rows |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `elephant` | 4,419 | 0.09% | 32.38 | 11062.43 | 20474.01 | 45772.58 | 27.5 |
| `large` | 2,932 | 0.03% | 26.58 | 9933.95 | 16580.89 | 30044.44 | 25.5 |
| `small` | 2,480 | 0.08% | 16.52 | 9279.38 | 16595.02 | 33654.43 | 14.1 |
| `global` | 169 | 4.14% | 34.88 | 21395.83 | 37952.62 | 56428.61 | 29.5 |

- **Tenant Isolation Check:** `small` tenant P95 = `9279.38 ms` vs `elephant` (50% of all spans) P95 = `11062.43 ms` (ratio `1.19x`).

## 4. Query Mode (`native` vs `ch_compat`) & Wire Protocol Breakdown

| Dimension | Bucket | Count | Err % | P50 (ms) | P95 (ms) | P99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| Mode | `ch_compat` | 1,985 | 0.40% | 23.99 | 9322.09 | 17899.68 |
| Mode | `native` | 8,015 | 0.07% | 25.44 | 10484.79 | 19236.63 |
| Protocol | `http` | 5,067 | 0.16% | 25.77 | 10432.66 | 19117.63 |
| Protocol | `tcp_lz4` | 4,933 | 0.12% | 24.25 | 10022.19 | 18976.74 |

## 5. Distributed Cluster Telemetry, Shard Balance & GCS Stats

- **Shards Observed:** `3` | **Total Spans Across Shards:** `712,541` | **Max/Mean Skew Ratio:** `1.0492` (`balanced=True`)

| Shard | Spans | Share % | Segments | Columnar Disk (MiB) |
| :--- | ---: | ---: | ---: | ---: |
| `shard_0 (http://127.0.0.1:4310)` | 221,849 | 31.13% | 7 | 197.93 |
| `shard_1 (http://127.0.0.1:4311)` | 241,481 | 33.89% | 8 | 218.08 |
| `shard_2 (http://127.0.0.1:4312)` | 249,211 | 34.97% | 8 | 225.41 |

### Process CPU & RSS Telemetry

| Role | Avg Total CPU % | Peak Total CPU % | Avg Total RSS (MiB) | Peak Total RSS (MiB) |
| :--- | ---: | ---: | ---: | ---: |
| `coordinator` | 16.8% | 111.7% | 742.7 | 1182.0 |
| `shard` | 2640.1% | 3084.0% | 14014.0 | 14825.8 |

### Cache & GCS / Object-Store Counter Deltas

| Metric | Delta During Benchmark |
| :--- | ---: |
| `trajectdb_s3_errors_total` | 0 |
| `trajectdb_column_cache_bytes` | 166,283,031 |
| `trajectdb_column_cache_hits_total` | 1,289,668 |
| `trajectdb_column_cache_misses_total` | 2,170 |
| `trajectdb_kernel_mmap_read_hits_total` | 1,972,531 |
| `trajectdb_query_cache_hits_total` | 165 |

## 6. Data-Layout Fitness Diagnostics (`EXPLAIN ANALYZE`)

### SLO Breach: `agent_graph_and_trajectory` (Observed P95 = `11934.74 ms` > SLO `100 ms`, Errors = `0.00%`)

- **`q_03004`** (`trajectory_pattern_match`, tier=`elephant`, mode=`native`, proto=`tcp_lz4`, latency=`44961.60 ms`, rows=`36`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT trace_id, count() AS steps, sum(cost) AS total_cost, sum(latency_ms) AS total_ms FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND TRAJECTORY 'LLM >> GUARDRAIL' AND start_time >= '2026-11-12 02:18:31.758582' AND start_time < '2026-11-14 02:19:08.758582' GROUP BY trace_id ORDER BY total_cost DESC LIMIT 40
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('LLM >> GUARDRAIL')\n  ActualExecution: elapsed_ms=5.744, rows_returned=10, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('LLM >> GUARDRAIL')\n  ActualExecution: elapsed_ms=6.710, rows_returned=7, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('LLM >> GUARDRAIL')\n  ActualExecution: elapsed_ms=7.014, rows_returned=10, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('LLM >> GUARDRAIL')\n  ActualExecution: elapsed_ms=8.378, rows_returned=9, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=36, elapsed_ms=11.381",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_04512`** (`trajectory_pattern_match`, tier=`small`, mode=`native`, proto=`tcp_lz4`, latency=`33654.43 ms`, rows=`1`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT trace_id, count() AS steps, sum(cost) AS total_cost, sum(latency_ms) AS total_ms FROM spans WHERE project_id = '5a000023-0000-4000-8000-000000000023' AND TRAJECTORY 'AGENT -> RETRIEVER >> LLM' AND start_time >= '2026-11-14 01:52:10.758582' AND start_time < '2026-11-28 01:52:37.758582' GROUP BY trace_id ORDER BY total_cost DESC LIMIT 41
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('AGENT -> RETRIEVER >> LLM')\n  ActualExecution: elapsed_ms=1.789, rows_returned=0, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('AGENT -> RETRIEVER >> LLM')\n  ActualExecution: elapsed_ms=1.852, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('AGENT -> RETRIEVER >> LLM')\n  ActualExecution: elapsed_ms=2.616, rows_returned=1, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('AGENT -> RETRIEVER >> LLM')\n  ActualExecution: elapsed_ms=2.241, rows_returned=0, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=1, elapsed_ms=4.897",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_03301`** (`trajectory_pattern_match`, tier=`elephant`, mode=`native`, proto=`tcp_lz4`, latency=`26096.33 ms`, rows=`35`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT trace_id, count() AS steps, sum(cost) AS total_cost, sum(latency_ms) AS total_ms FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND TRAJECTORY 'LLM -> TOOL' AND start_time >= '2026-11-06 19:27:24.758582' AND start_time < '2026-11-07 19:27:34.758582' GROUP BY trace_id ORDER BY total_cost DESC LIMIT 35
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('LLM -> TOOL')\n  ActualExecution: elapsed_ms=4.111, rows_returned=35, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('LLM -> TOOL')\n  ActualExecution: elapsed_ms=4.802, rows_returned=35, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('LLM -> TOOL')\n  ActualExecution: elapsed_ms=4.847, rows_returned=35, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=true, eval_lsm_overlay=false\n  StructuralScan.Trajectory('LLM -> TOOL')\n  ActualExecution: elapsed_ms=8.464, rows_returned=35, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=140, elapsed_ms=10.630",
      "shard": "coordinator_summary"
    }
  ]
  ```

### SLO Breach: `filters_fulltext` (Observed P95 = `20498.43 ms` > SLO `100 ms`, Errors = `0.20%`)

- **`q_06777`** (`fagi_native_search_text_compound`, tier=`elephant`, mode=`native`, proto=`http`, latency=`45772.58 ms`, rows=`3`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT id, trace_id, parent_span_id, project_id, environment, name, observation_type, service_name, start_time, end_time, latency_ms, status, status_message, model, provider, prompt_tokens, completion_tokens, total_tokens, cost, end_user_id, trace_session_id, project_version_id, eval_status FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-10T23:09:27.758582Z' AND start_time < '2026-11-17T23:09:27.758582Z' AND SEARCH_TEXT('tok_voice_barge_in_event') AND SEARCH_TEXT('tok_sandbox_exec_oom_killed') ORDER BY start_time DESC, id DESC LIMIT 25 OFFSET 0
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=2065.659, rows_returned=0, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=2186.004, rows_returned=1, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=2273.173, rows_returned=1, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=2472.024, rows_returned=1, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=3, elapsed_ms=2475.353",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_09599`** (`fagi_native_search_text_single`, tier=`elephant`, mode=`native`, proto=`http`, latency=`32567.91 ms`, rows=`25`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT id, trace_id, parent_span_id, project_id, environment, name, observation_type, service_name, start_time, end_time, latency_ms, status, status_message, model, provider, prompt_tokens, completion_tokens, total_tokens, cost, end_user_id, trace_session_id, project_version_id, eval_status FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-02T23:07:54.758582Z' AND start_time < '2026-11-05T23:07:54.758582Z' AND SEARCH_TEXT('tok_voice_jitter_spike_350ms') ORDER BY start_time DESC, id DESC LIMIT 25 OFFSET 0
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1088.279, rows_returned=23, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1119.812, rows_returned=25, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1233.699, rows_returned=21, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1257.321, rows_returned=24, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=93, elapsed_ms=1259.920",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_06815`** (`fulltext_search_text_compound`, tier=`elephant`, mode=`native`, proto=`tcp_lz4`, latency=`29509.91 ms`, rows=`25`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT id, trace_id, name, status, latency_ms, cost, start_time FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND (SEARCH_TEXT('tok_session_memory_recall') OR SEARCH_TEXT('tok_llm_completion_ok')) AND start_time >= '2026-11-01 00:01:30.758582' AND start_time < '2026-11-30 18:41:27.977113' ORDER BY start_time DESC LIMIT 25
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=211.650, rows_returned=25, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=306.869, rows_returned=25, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=272.645, rows_returned=25, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=222.013, rows_returned=25, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=100, elapsed_ms=309.581",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **Error `q_03296`:** `TimeoutError: timed out`
- **Error `q_06221`:** `TimeoutError: timed out`

### SLO Breach: `filters_shredded_attrs` (Observed P95 = `539.84 ms` > SLO `100 ms`, Errors = `0.38%`)

- **`q_01191`** (`fagi_native_attr_equals`, tier=`elephant`, mode=`native`, proto=`http`, latency=`26623.61 ms`, rows=`0`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT id, trace_id, parent_span_id, project_id, environment, name, observation_type, service_name, start_time, end_time, latency_ms, status, status_message, model, provider, prompt_tokens, completion_tokens, total_tokens, cost, end_user_id, trace_session_id, project_version_id, eval_status FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-17T14:55:47.758582Z' AND start_time < '2026-11-18T14:55:47.758582Z' AND attributes.gen_ai.usage.input_tokens = 'gemini-3.8-flash' ORDER BY start_time DESC, id DESC LIMIT 50 OFFSET 0
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=5007.416, rows_returned=0, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4610.213, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4880.372, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=6203.447, rows_returned=0, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=0, elapsed_ms=6206.202",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_06981`** (`fagi_native_attr_equals`, tier=`elephant`, mode=`native`, proto=`http`, latency=`26180.37 ms`, rows=`0`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT id, trace_id, parent_span_id, project_id, environment, name, observation_type, service_name, start_time, end_time, latency_ms, status, status_message, model, provider, prompt_tokens, completion_tokens, total_tokens, cost, end_user_id, trace_session_id, project_version_id, eval_status FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-01T16:45:32.758582Z' AND start_time < '2026-11-02T16:45:32.758582Z' AND attributes.langgraph_checkpoint_ns = 'gpt-6.1-sol' ORDER BY start_time DESC, id DESC LIMIT 50 OFFSET 0
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=3637.464, rows_returned=0, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=3541.275, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=3971.405, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4480.472, rows_returned=0, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=0, elapsed_ms=4483.317",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_00901`** (`fagi_native_attr_equals`, tier=`elephant`, mode=`native`, proto=`tcp_lz4`, latency=`16209.69 ms`, rows=`0`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT id, trace_id, parent_span_id, project_id, environment, name, observation_type, service_name, start_time, end_time, latency_ms, status, status_message, model, provider, prompt_tokens, completion_tokens, total_tokens, cost, end_user_id, trace_session_id, project_version_id, eval_status FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-08T05:33:13.758582Z' AND start_time < '2026-11-09T05:33:13.758582Z' AND attributes.llm.token_count.prompt = 'claude-3-5-haiku' ORDER BY start_time DESC, id DESC LIMIT 50 OFFSET 0
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=3520.004, rows_returned=0, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=3270.757, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=3136.906, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=3126.017, rows_returned=0, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=0, elapsed_ms=3523.027",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **Error `q_00836`:** `ServerException: Code: 36.
Code: 36. DB::Exception: Invalid argument: shard query HTTP 400: {"error":"Query execution error: query exceeded max_query_ms deadline during execution"}. Stack trace:

`
- **Error `q_04660`:** `TimeoutError: timed out`
- **Error `q_05432`:** `TimeoutError: timed out`

### SLO Breach: `multi_tenant_and_cross_shard` (Observed P95 = `2393.41 ms` > SLO `250 ms`, Errors = `1.75%`)

- **`q_06819`** (`global_admin_cross_shard_search`, tier=`global`, mode=`ch_compat`, proto=`tcp_lz4`, latency=`56428.61 ms`, rows=`11`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT project_id, count() AS matching_spans, uniq(trace_id) AS matching_traces FROM spans WHERE SEARCH_TEXT('tok_citation_verified_ok') AND start_time >= '2026-11-01 00:01:30.758582' AND start_time < '2026-11-30 18:40:44.977113' GROUP BY project_id ORDER BY matching_spans DESC LIMIT 11
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=9062.167, rows_returned=11, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=9269.623, rows_returned=11, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=9367.146, rows_returned=11, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=9305.449, rows_returned=11, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=44, elapsed_ms=9369.951",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_09332`** (`global_admin_cross_shard_search`, tier=`global`, mode=`ch_compat`, proto=`tcp_lz4`, latency=`50198.78 ms`, rows=`20`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT project_id, count() AS matching_spans, uniq(trace_id) AS matching_traces FROM spans WHERE SEARCH_TEXT('tok_streaming_chunk_done') AND start_time >= '2026-11-01 00:01:30.758582' AND start_time < '2026-11-30 18:41:27.977113' GROUP BY project_id ORDER BY matching_spans DESC LIMIT 20
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=8847.777, rows_returned=20, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=8960.824, rows_returned=20, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=8875.670, rows_returned=20, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=10063.528, rows_returned=20, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=80, elapsed_ms=10066.700",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_05183`** (`global_admin_model_fleet`, tier=`global`, mode=`native`, proto=`http`, latency=`30123.11 ms`, rows=`28`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT provider, model, count() AS spans, uniq(project_id) AS active_tenants, sum(cost) AS fleet_cost, P95(latency_ms) AS p95_ms FROM spans WHERE start_time >= '2026-11-24 07:08:41.758582' AND start_time < '2026-11-24 19:09:31.758582' GROUP BY provider, model ORDER BY spans DESC LIMIT 28
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4.179, rows_returned=28, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4.586, rows_returned=28, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4.365, rows_returned=28, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=false, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=5.638, rows_returned=28, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=112, elapsed_ms=7.607",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **Error `q_02078`:** `TimeoutError: timed out`
- **Error `q_02147`:** `TimeoutError: timed out`
- **Error `q_02883`:** `TimeoutError: timed out`

### SLO Breach: `semantic_hybrid_search` (Observed P95 = `15463.99 ms` > SLO `100 ms`, Errors = `0.00%`)

- **`q_03269`** (`fagi_native_semantic_hybrid_similar_to`, tier=`small`, mode=`native`, proto=`http`, latency=`22411.27 ms`, rows=`0`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT id, trace_id, parent_span_id, project_id, environment, name, observation_type, service_name, start_time, end_time, latency_ms, status, status_message, model, provider, prompt_tokens, completion_tokens, total_tokens, cost, end_user_id, trace_session_id, project_version_id, eval_status FROM spans WHERE project_id = '5a000026-0000-4000-8000-000000000026' AND start_time >= '2026-11-01T00:01:30.758582Z' AND start_time < '2026-11-30T18:40:36.758582Z' AND model = 'gpt-4.1' AND SIMILAR_TO 'sql planner query rewrite slow aggregation' TOP 20 ORDER BY start_time DESC, id DESC LIMIT 20 OFFSET 0
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=true, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'gpt-4.1'\n  IndexScan.HNSW('sql planner query rewrite slow aggregation', top_k=20)\n  ActualExecution: elapsed_ms=9.052, rows_returned=0, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=true, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'gpt-4.1'\n  IndexScan.HNSW('sql planner query rewrite slow aggregation', top_k=20)\n  ActualExecution: elapsed_ms=9.858, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=true, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'gpt-4.1'\n  IndexScan.HNSW('sql planner query rewrite slow aggregation', top_k=20)\n  ActualExecution: elapsed_ms=9.973, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=true, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'gpt-4.1'\n  IndexScan.HNSW('sql planner query rewrite slow aggregation', top_k=20)\n  ActualExecution: elapsed_ms=10.669, rows_returned=0, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=0, elapsed_ms=12.437",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_06894`** (`similar_to_filtered`, tier=`small`, mode=`native`, proto=`http`, latency=`22298.83 ms`, rows=`0`, segs_scanned=`13`, segs_pruned=`19`)
  ```sql
  SELECT id, trace_id, name, model, status, latency_ms, cost, start_time FROM spans WHERE project_id = '5a000010-0000-4000-8000-000000000010' AND SIMILAR_TO 'context window overflow during code synthesis tok_token_quota_throttled' TOP 50 AND model = 'claude-opus-4-8' AND status = 'ERROR' AND start_time >= '2026-11-01 00:01:30.758582' AND start_time < '2026-11-30 18:41:16.977113' ORDER BY start_time DESC LIMIT 25
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=3, scanned=4\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=true, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'claude-opus-4-8'\n  IndexScan.HNSW('context window overflow during code synthesis tok_token_quota_throttled', top_k=50)\n  ActualExecution: elapsed_ms=5.484, rows_returned=0, segments_scanned=4, segments_pruned=3",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=5, scanned=3\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=true, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'claude-opus-4-8'\n  IndexScan.HNSW('context window overflow during code synthesis tok_token_quota_throttled', top_k=50)\n  ActualExecution: elapsed_ms=4.504, rows_returned=0, segments_scanned=3, segments_pruned=5",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=5, scanned=3\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=true, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'claude-opus-4-8'\n  IndexScan.HNSW('context window overflow during code synthesis tok_token_quota_throttled', top_k=50)\n  ActualExecution: elapsed_ms=4.841, rows_returned=0, segments_scanned=3, segments_pruned=5",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=6, scanned=3\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=true, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'claude-opus-4-8'\n  IndexScan.HNSW('context window overflow during code synthesis tok_token_quota_throttled', top_k=50)\n  ActualExecution: elapsed_ms=4.029, rows_returned=0, segments_scanned=3, segments_pruned=6",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=13, segments_pruned=19, rows_scanned=0, elapsed_ms=7.227",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_03273`** (`hybrid_search_rrf`, tier=`elephant`, mode=`native`, proto=`http`, latency=`21654.12 ms`, rows=`17`, segs_scanned=`0`, segs_pruned=`0`)
  ```sql
  HYBRID SEARCH 'session memory recall stale entity state mirror-service tok_cache_prefix_busted_ts' LIMIT 17
  ```

### SLO Breach: `sessions` (Observed P95 = `998.36 ms` > SLO `100 ms`, Errors = `0.00%`)

- **`q_04728`** (`fagi_native_session_list`, tier=`elephant`, mode=`native`, proto=`tcp_lz4`, latency=`7955.25 ms`, rows=`50`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT trace_session_id, any(project_id) AS project_id, min(start_time) AS started_at, max(end_time) AS ended_at, uniq(trace_id) AS trace_count, count() AS span_count, sum(cost) AS total_cost, sum(total_tokens) AS total_tokens, sum(prompt_tokens) AS prompt_tokens, sum(completion_tokens) AS completion_tokens, avg(latency_ms) AS avg_latency_ms, P95(latency_ms) AS p95_latency_ms, COUNT_IF(status = 'ERROR') AS error_count, any(end_user_id) AS end_user_id FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-01T00:01:30.758582Z' AND start_time < '2026-11-30T18:40:36.758582Z' AND trace_session_id IS NOT NULL AND trace_session_id != '' GROUP BY trace_session_id ORDER BY started_at DESC, trace_session_id DESC LIMIT 50 OFFSET 0
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=332.044, rows_returned=50, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=380.396, rows_returned=50, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=379.233, rows_returned=50, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=385.977, rows_returned=50, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=200, elapsed_ms=410.123",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_01686`** (`session_list`, tier=`elephant`, mode=`native`, proto=`http`, latency=`4692.08 ms`, rows=`20`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT trace_session_id, count() AS span_count, uniq(trace_id) AS trace_count, sum(total_tokens) AS total_tokens, sum(cost) AS total_cost, min(start_time) AS first_seen, max(start_time) AS last_seen FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND trace_session_id IS NOT NULL AND start_time >= '2026-11-01 00:01:30.758582' AND start_time < '2026-11-30 18:41:09.977113' GROUP BY trace_session_id ORDER BY last_seen DESC LIMIT 20 OFFSET 0
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=167.993, rows_returned=20, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=207.541, rows_returned=20, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=218.590, rows_returned=20, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=224.182, rows_returned=20, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=80, elapsed_ms=226.962",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_08662`** (`fagi_native_session_nav`, tier=`elephant`, mode=`native`, proto=`http`, latency=`4051.74 ms`, rows=`100`, segs_scanned=`64`, segs_pruned=`0`)
  ```sql
  SELECT trace_session_id, min(start_time) AS started_at, max(coalesce(end_time, start_time)) AS ended_at, uniq(trace_id) AS trace_count, sum(total_tokens) AS total_tokens, sum(cost) AS total_cost, any(input) AS first_message, anyLast(input) AS last_message FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-01T00:01:30.758582Z' AND start_time < '2026-11-30T18:40:36.758582Z' AND trace_session_id IS NOT NULL AND trace_session_id != '' GROUP BY trace_session_id ORDER BY started_at DESC, trace_session_id DESC LIMIT 100
  ```
  ```text
  EXPLAIN ANALYZE failed: HTTP 400: {"error":"shard query HTTP 400: {\"error\":\"Query execution error: query exceeded max_query_memory_bytes budget (2147494064 > 2147483648 bytes)\"}"}
  ```

### SLO Breach: `span_list` (Observed P95 = `131.46 ms` > SLO `100 ms`, Errors = `0.08%`)

- **`q_06895`** (`fagi_native_span_list_filtered_sorted`, tier=`elephant`, mode=`native`, proto=`http`, latency=`1036.66 ms`, rows=`100`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT id, trace_id, parent_span_id, project_id, environment, name, observation_type, service_name, start_time, end_time, latency_ms, status, status_message, model, provider, prompt_tokens, completion_tokens, total_tokens, cost, end_user_id, trace_session_id, project_version_id, eval_status FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-01T00:01:30.758582Z' AND start_time < '2026-11-30T18:40:36.758582Z' AND model = 'llama-3.3-70b-instruct' ORDER BY latency_ms DESC LIMIT 100 OFFSET 500
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'llama-3.3-70b-instruct'\n  ActualExecution: elapsed_ms=227.435, rows_returned=100, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'llama-3.3-70b-instruct'\n  ActualExecution: elapsed_ms=235.929, rows_returned=100, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'llama-3.3-70b-instruct'\n  ActualExecution: elapsed_ms=229.378, rows_returned=100, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  Filter.model = 'llama-3.3-70b-instruct'\n  ActualExecution: elapsed_ms=229.318, rows_returned=100, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=400, elapsed_ms=238.617",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_00772`** (`fagi_native_span_list_page`, tier=`elephant`, mode=`native`, proto=`http`, latency=`856.93 ms`, rows=`100`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT id, trace_id, parent_span_id, project_id, environment, name, observation_type, service_name, start_time, end_time, latency_ms, status, status_message, model, provider, prompt_tokens, completion_tokens, total_tokens, cost, end_user_id, trace_session_id, project_version_id, eval_status FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-06T05:36:04.758582Z' AND start_time < '2026-11-13T05:36:04.758582Z' ORDER BY start_time DESC, id DESC LIMIT 100 OFFSET 500
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=143.207, rows_returned=100, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=159.025, rows_returned=100, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=151.015, rows_returned=100, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=152.447, rows_returned=100, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=400, elapsed_ms=161.839",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_08422`** (`fagi_native_span_list_page`, tier=`large`, mode=`native`, proto=`tcp_lz4`, latency=`728.14 ms`, rows=`100`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT id, trace_id, parent_span_id, project_id, environment, name, observation_type, service_name, start_time, end_time, latency_ms, status, status_message, model, provider, prompt_tokens, completion_tokens, total_tokens, cost, end_user_id, trace_session_id, project_version_id, eval_status FROM spans WHERE project_id = '1a000003-0000-4000-8000-000000000003' AND start_time >= '2026-11-25T06:17:33.758582Z' AND start_time < '2026-11-28T06:17:33.758582Z' ORDER BY start_time DESC, id DESC LIMIT 100 OFFSET 500
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=128.526, rows_returned=100, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=122.410, rows_returned=100, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=131.800, rows_returned=100, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=133.428, rows_returned=100, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=400, elapsed_ms=136.006",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **Error `q_09297`:** `TimeoutError: timed out`

### SLO Breach: `trace_list_detail` (Observed P95 = `632.97 ms` > SLO `100 ms`, Errors = `0.08%`)

- **`q_01632`** (`trace_list_roots`, tier=`elephant`, mode=`ch_compat`, proto=`tcp_lz4`, latency=`8195.02 ms`, rows=`0`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT trace_id, id AS root_span_id, name, model, status, latency_ms, cost, start_time FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND parent_span_id = '' AND service_name = 'sql-analyst-agent' AND start_time >= '2026-11-01 00:01:30.758582' AND start_time < '2026-11-30 18:41:16.977113' ORDER BY start_time DESC LIMIT 50
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=987.973, rows_returned=0, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=980.900, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1072.114, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1101.552, rows_returned=0, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=0, elapsed_ms=1103.905",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_00712`** (`trace_list_roots`, tier=`elephant`, mode=`ch_compat`, proto=`tcp_lz4`, latency=`7778.51 ms`, rows=`0`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT trace_id, id AS root_span_id, name, model, status, latency_ms, cost, start_time FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND parent_span_id = '' AND service_name = 'compliance-guardrail' AND start_time >= '2026-11-01 00:01:30.758582' AND start_time < '2026-11-30 18:41:20.977113' ORDER BY start_time DESC LIMIT 50
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=887.938, rows_returned=0, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=964.109, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1015.851, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1162.115, rows_returned=0, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=0, elapsed_ms=1164.583",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_02080`** (`trace_list_roots`, tier=`elephant`, mode=`ch_compat`, proto=`http`, latency=`7542.28 ms`, rows=`0`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT trace_id, id AS root_span_id, name, model, status, latency_ms, cost, start_time FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND parent_span_id = '' AND service_name = 'voice-concierge' AND start_time >= '2026-11-01 00:01:30.758582' AND start_time < '2026-11-30 18:41:14.977113' ORDER BY start_time DESC LIMIT 50
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=966.566, rows_returned=0, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1074.965, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1012.994, rows_returned=0, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=false, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=1137.736, rows_returned=0, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=0, elapsed_ms=1140.533",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **Error `q_06158`:** `TimeoutError: timed out`

### SLO Breach: `usage_hub_voice_catalog` (Observed P95 = `500.57 ms` > SLO `100 ms`, Errors = `0.00%`)

- **`q_03381`** (`fagi_native_property_catalog_values`, tier=`large`, mode=`native`, proto=`http`, latency=`28133.77 ms`, rows=`25`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT attributes.gen_ai.request.parameters AS attr_value, count() AS occurrence_count FROM spans WHERE project_id = '1a000002-0000-4000-8000-000000000002' AND start_time >= '2026-11-20T14:46:49.758582Z' AND start_time < '2026-11-27T14:46:49.758582Z' AND attributes.gen_ai.request.parameters IS NOT NULL GROUP BY attr_value ORDER BY occurrence_count DESC, attr_value ASC LIMIT 25
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4314.860, rows_returned=25, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4547.625, rows_returned=25, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=5370.584, rows_returned=25, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=6133.064, rows_returned=25, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=100, elapsed_ms=6136.361",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_08484`** (`fagi_native_property_catalog_values`, tier=`large`, mode=`native`, proto=`http`, latency=`27143.19 ms`, rows=`25`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT attributes.llm.token_count.total AS attr_value, count() AS occurrence_count FROM spans WHERE project_id = '1a000004-0000-4000-8000-000000000004' AND start_time >= '2026-11-21T18:12:14.758582Z' AND start_time < '2026-11-28T18:12:14.758582Z' AND attributes.llm.token_count.total IS NOT NULL GROUP BY attr_value ORDER BY occurrence_count DESC, attr_value ASC LIMIT 25
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4299.032, rows_returned=25, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4317.770, rows_returned=25, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4325.379, rows_returned=25, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=4287.587, rows_returned=25, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=100, elapsed_ms=4329.334",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_09031`** (`fagi_native_property_catalog_values`, tier=`large`, mode=`native`, proto=`tcp_lz4`, latency=`6964.28 ms`, rows=`25`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT attributes.gen_ai.usage.input_tokens AS attr_value, count() AS occurrence_count FROM spans WHERE project_id = '1a000004-0000-4000-8000-000000000004' AND start_time >= '2026-11-24T17:14:49.758582Z' AND start_time < '2026-11-25T17:14:49.758582Z' AND attributes.gen_ai.usage.input_tokens IS NOT NULL GROUP BY attr_value ORDER BY occurrence_count DESC, attr_value ASC LIMIT 25
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=737.790, rows_returned=25, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=731.245, rows_returned=25, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=734.324, rows_returned=25, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=749.231, rows_returned=25, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=100, elapsed_ms=752.594",
      "shard": "coordinator_summary"
    }
  ]
  ```

### SLO Breach: `users` (Observed P95 = `403.55 ms` > SLO `100 ms`, Errors = `0.00%`)

- **`q_05241`** (`fagi_native_user_list`, tier=`elephant`, mode=`native`, proto=`tcp_lz4`, latency=`6111.41 ms`, rows=`50`, segs_scanned=`None`, segs_pruned=`None`)
  ```sql
  SELECT end_user_id, min(start_time) AS first_seen, max(start_time) AS last_seen, uniq(trace_id) AS trace_count, count() AS span_count, sum(cost) AS total_cost, sum(total_tokens) AS total_tokens, sum(prompt_tokens) AS prompt_tokens, sum(completion_tokens) AS completion_tokens, avg(latency_ms) AS avg_latency_ms, P95(latency_ms) AS p95_latency_ms, COUNT_IF(status = 'ERROR') AS error_count, uniq(trace_session_id) AS session_count FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-01T00:01:30.758582Z' AND start_time < '2026-11-30T18:40:36.758582Z' AND end_user_id IS NOT NULL AND end_user_id != '' AND 1006272 = 1006272 GROUP BY end_user_id ORDER BY last_seen DESC, end_user_id DESC LIMIT 50 OFFSET 0
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=300.617, rows_returned=50, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=293.738, rows_returned=50, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=331.299, rows_returned=50, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=310.525, rows_returned=50, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=200, elapsed_ms=335.243",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_05056`** (`fagi_native_user_list`, tier=`elephant`, mode=`native`, proto=`http`, latency=`4897.32 ms`, rows=`50`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT end_user_id, min(start_time) AS first_seen, max(start_time) AS last_seen, uniq(trace_id) AS trace_count, count() AS span_count, sum(cost) AS total_cost, sum(total_tokens) AS total_tokens, sum(prompt_tokens) AS prompt_tokens, sum(completion_tokens) AS completion_tokens, avg(latency_ms) AS avg_latency_ms, P95(latency_ms) AS p95_latency_ms, COUNT_IF(status = 'ERROR') AS error_count, uniq(trace_session_id) AS session_count FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND start_time >= '2026-11-01T00:01:30.758582Z' AND start_time < '2026-11-30T18:40:36.758582Z' AND end_user_id IS NOT NULL AND end_user_id != '' GROUP BY end_user_id ORDER BY last_seen DESC, end_user_id DESC LIMIT 50 OFFSET 0
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=306.884, rows_returned=50, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=299.398, rows_returned=50, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=319.820, rows_returned=50, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=336.422, rows_returned=50, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=200, elapsed_ms=364.468",
      "shard": "coordinator_summary"
    }
  ]
  ```
- **`q_05678`** (`user_list_rollup`, tier=`elephant`, mode=`native`, proto=`http`, latency=`4621.81 ms`, rows=`20`, segs_scanned=`32`, segs_pruned=`0`)
  ```sql
  SELECT end_user_id, count() AS span_count, uniq(trace_id) AS trace_count, uniq(trace_session_id) AS session_count, sum(total_tokens) AS total_tokens, sum(cost) AS total_cost, max(start_time) AS last_seen FROM spans WHERE project_id = 'e1e00001-0000-4000-8000-000000000001' AND end_user_id IS NOT NULL AND start_time >= '2026-11-01 00:01:30.758582' AND start_time < '2026-11-30 18:41:08.977113' GROUP BY end_user_id ORDER BY total_cost DESC LIMIT 20 OFFSET 40
  ```
  ```text
  [
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=7, pruned_by_zonemap_or_bloom=0, scanned=7\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=168.628, rows_returned=20, segments_scanned=7, segments_pruned=0",
      "shard": "shard_0"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=187.614, rows_returned=20, segments_scanned=8, segments_pruned=0",
      "shard": "shard_1"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=8, pruned_by_zonemap_or_bloom=0, scanned=8\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=207.205, rows_returned=20, segments_scanned=8, segments_pruned=0",
      "shard": "shard_2"
    },
    {
      "plan": "QueryPlan(table=spans)\n  Segments: total=9, pruned_by_zonemap_or_bloom=0, scanned=9\n  FastPath: columnar_projection=true, shredded_attr_subcolumns=true\n  Pushdown: bloom=true, zonemap=true, bm25=false, hnsw=false, trajectory=false, eval_lsm_overlay=false\n  ActualExecution: elapsed_ms=190.630, rows_returned=20, segments_scanned=9, segments_pruned=0",
      "shard": "shard_3"
    },
    {
      "plan": "DistributedExplainAnalyze: shards_queried=4, segments_scanned=32, segments_pruned=0, rows_scanned=80, elapsed_ms=214.953",
      "shard": "coordinator_summary"
    }
  ]
  ```

