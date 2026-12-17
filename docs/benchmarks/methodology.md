# Benchmark methodology

## Read an archived result {#read}

[Results](results-summary.md) are historical observations. Use the linked JSON for individual query measurements and the report for hardware and workload details. A report date and the package version at commit time do not establish the execution timestamp or binary hash.

Separate results from the same machine from published measurements on another machine. Record CPU architecture, memory, local disks, cloud region, object-store class, client protocol, compression and engine versions. A library call and a network request have different costs.

## Reproduce a workload {#reproduce}

1. Choose a suite below. Pin the source revision, dependency lockfile, dataset checksum, runner arguments, query list and comparator version. Save these with the run timestamp and machine configuration.
2. Build both engines with comparable settings. Isolate the host, load identical data and check counts, types and order-sensitive results before timing.
3. Record result-cache, engine block-cache, filesystem-cache and remote-cache policies separately. Check cache-hit counters. Repeat the same cold and warm procedure on both systems.
4. Save every trial, timeout, error and parity verdict. Compare identical query sets and report excluded cases. Check recall against independent ground truth for approximate search.
5. Publish raw records alongside summaries. A geometric mean of query latencies, a sum of query times and a workload percentile answer different questions.

| Workload | Procedure |
| --- | --- |
| Search | [SearchBench](searchbench.md) |
| Analytics | [ClickBench](clickbench.md) and [TPC-H](tpch.md) |
| JSON | [JSONBench](jsonbench.md) |
| Vector and hybrid | [VectorDBBench](ann.md) |
| Distributed telemetry | [Multi-agent comparison](multi-agent-scale-vs-clickhouse.md) |
| Multi-process cluster | [Cluster client](#cluster) |
| Public data | [Dataset harness](real-world-benchmarks.md) |

## Multi-process cluster {#cluster}

The [cluster report](https://github.com/future-agi/trajectdb/blob/main/benchmarks/cluster/gcp_multinode_n2d_standard_32.json) is the JSON output of the [`multinode_cluster_bench`](https://github.com/future-agi/trajectdb/blob/main/examples/multinode_cluster_bench.rs) example, a plain-HTTP client for a running `trajectdb coordinator`. The client:

1. Requires `GET /api/v1/cluster/topology` on the coordinator to report at least two shards.
2. Sends `--traces` traces of two spans each to `POST /api/v1/spans/batch` from 8 threads, in batches of 250 traces, then calls `POST /api/v1/admin/flush`. It fails unless `SELECT COUNT(*)` and the counts of a `GROUP BY model` query equal the number of spans it sent, so the shards must start empty.
3. Reads `trajectdb_coordinator_scatter_queries_total` and `trajectdb_coordinator_query_cache_hits_total` from the coordinator's `GET /metrics`. It then runs `--clients` threads for `--duration-secs`, each repeating one of three fixed `SELECT` statements through `POST /api/v1/query` with no concurrent writes, and reads both counters again.
4. With `--unique-nonce`, prefixes each statement with a SQL comment unique to the request. With `--require-uncached`, fails when the coordinator cache-hit delta is not zero. Any HTTP or network error fails the run.

The report records `shards`, `traces`, `clients`, the measured soak time `duration_s`, `total_queries` and the two coordinator counter deltas. In the archived report `coord_scatter_queries_delta` equals `total_queries` (`53,025`) and `coord_query_cache_hits_delta` is `0`, so the coordinator result cache answered no query during the soak. The report does not record whether `--unique-nonce` or `--require-uncached` was passed, the coordinator or shard command lines, the source revision, the host or where the shards ran. It records no shard counters, so it does not show whether the shard SQL result caches were off: `trajectdb serve` keeps its result cache on unless started with `--disable-query-cache` or `TRAJECTDB_DISABLE_QUERY_CACHE`. The commands that produced the archived report are not in the repository.

To repeat the measurement on one host, start two empty shards with their result caches off and a coordinator with its cache off, then run the client. These commands describe a new run, not the archived one.

<!-- illustrative -->
```bash
cargo build --locked --release --bin trajectdb --example multinode_cluster_bench
./target/release/trajectdb serve --data "${SHARD0_DIR:?}" --node-id shard-0 \
  --bind 127.0.0.1:4401 --disable-query-cache &
./target/release/trajectdb serve --data "${SHARD1_DIR:?}" --node-id shard-1 \
  --bind 127.0.0.1:4402 --disable-query-cache &
./target/release/trajectdb coordinator --bind 127.0.0.1:4320 \
  --shards 0=http://127.0.0.1:4401,1=http://127.0.0.1:4402 --no-coord-query-cache &
# Continue once GET /health returns 200 on ports 4401, 4402 and 4320.
./target/release/examples/multinode_cluster_bench --coord 127.0.0.1:4320 \
  --traces 25000 --clients 32 --duration-secs 15 --unique-nonce --require-uncached \
  --out-json multinode_report.json
```

Read `trajectdb_query_cache_hits_total` from each shard's `GET /metrics` before starting the client and after it exits, because the client reads only coordinator counters. Save both shard deltas with the report, together with the command lines, source revision and host. The client sends no API key and does not use TLS, so it needs a coordinator without authentication. A non-loopback coordinator or shard bind without TLS and authentication is refused unless `--allow-insecure-bind` is passed, which is meant for an isolated network only.

## Limits

The repository does not contain every external harness or historic client configuration. Do not infer result correctness from latency or compare throughput across different recall thresholds.

## Not supported

Archived metrics cannot establish a capacity target or a current release ranking.
