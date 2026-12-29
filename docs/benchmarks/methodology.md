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
3. Reads `trajectdb_coordinator_scatter_queries_total`, `trajectdb_coordinator_query_cache_hits_total` and `trajectdb_reader_routed_queries_total` from the coordinator's `GET /metrics`, and `trajectdb_query_cache_hits_total` from the `GET /metrics` of every shard endpoint the topology lists. It then runs `--clients` threads for `--duration-secs`, each repeating one of three fixed `SELECT` statements through `POST /api/v1/query` with no concurrent writes, and reads all of these counters again.
4. With `--unique-nonce`, prefixes each statement with a SQL comment unique to the request. With `--require-uncached`, fails when the coordinator cache-hit delta is not zero. After writing the report it also fails when any shard cache-hit delta is not zero, when a shard counter could not be read or went backwards, when the shard endpoint set changed, or when any query went to stateless reader pods, whose counters the client cannot read. Any HTTP or network error fails the run.

The current client also records its own argv and build, and for the coordinator and each shard endpoint the `trajectdb_build_info` labels (`version`, `git_sha`), whether the result cache was on (`trajectdb_coordinator_query_cache_enabled`, `trajectdb_query_cache_enabled`), and each shard's counters before and after the soak (`shard_nodes`, `shard_query_cache_hits_delta`, `same_build_on_every_node`, `uncached_violations`). `git_sha` is the commit of the git checkout the binary was built from, or `TRAJECTDB_GIT_SHA` when the build environment sets it to a full 40-character commit id, and `unknown` for a build without either.

The report also has an `invocation` block: the client's argv, the file name and sha256 of the client binary, and the commit and Cargo profile it was built with. The report names no address: every non-loopback host in the argv, the endpoints and the error messages is written as `<host-N>`, numbered in the order the hosts were first seen, and home directories as `~`. [`benchmarks/cluster/record_provenance.py`](https://github.com/future-agi/trajectdb/blob/main/benchmarks/cluster/record_provenance.py) turns a report into a result file with the provenance block of [`bench_result_v2.json`](https://github.com/future-agi/trajectdb/blob/main/benchmarks/schema/bench_result_v2.json): the client and server binary checksums, the coordinator and shard command lines with hosts hidden, the client host, and the coordinator's and each shard's result-cache hits. It refuses, and the file fails the schema check, unless the client and every node were built from the checkout's commit and the run was shown to be uncached.

The archived report was written by an earlier client. It records `shards`, `traces`, `clients`, the measured soak time `duration_s`, `total_queries` and the two coordinator counter deltas. In it `coord_scatter_queries_delta` equals `total_queries` (`53,025`) and `coord_query_cache_hits_delta` is `0`, so the coordinator result cache answered no query during the soak. That report does not record whether `--unique-nonce` or `--require-uncached` was passed, the coordinator or shard command lines, the source revision, the host or where the shards ran. It records no shard counters, so it does not show whether the shard SQL result caches were off: `trajectdb serve` keeps its result cache on unless started with `--disable-query-cache` or `TRAJECTDB_DISABLE_QUERY_CACHE`. The commands that produced the archived report are not in the repository.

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

The client reads each shard's counters itself, so it must reach every shard endpoint the topology lists over plain HTTP. Save the command lines of the coordinator and the shards and the host with the report. For a run on three hosts, [`scripts/bench/cluster_3vm_runbook.sh`](https://github.com/future-agi/trajectdb/blob/main/scripts/bench/cluster_3vm_runbook.sh) prints the commands for each host and keeps a copy of them next to the report. The client sends no API key and does not use TLS, so it needs a coordinator and shards without authentication. A non-loopback coordinator or shard bind without TLS and authentication is refused unless `--allow-insecure-bind` is passed, which is meant for an isolated network only.

## Limits

The repository does not contain every external harness or historic client configuration. Do not infer result correctness from latency or compare throughput across different recall thresholds.

## Not supported

Archived metrics cannot establish a capacity target or a current release ranking.

## Earlier static comparison charts

The earlier static ClickHouse comparison charts (`docs/assets/hero-banner.png`, `docs/assets/why-trajectdb-architecture.png`, and `docs/assets/benchmark-comparison.png`) displayed figures from earlier runs recorded under [`benchmarks/raw/agy/README.md`](https://github.com/future-agi/trajectdb/blob/main/benchmarks/raw/agy/README.md) that do not satisfy current verification rules:

- The `4.18x` cold object-storage footprint ratio (`27.31 GB` vs `114.06 GB`) compared TrajectDB against ClickHouse whole-bucket prefix bytes (including uncollected pre-merge parts) rather than active part bytes.
- The cold latencies (`22.5 ms` hot SSD, `173.6 ms` cold GCS, `20.1 ms` NVMe cache ring) are single first runs after a restart; the warm latencies (`0.24–0.25 ms` warm P50, `0.30–0.32 ms` warm P95) and 32-worker concurrent stress QPS (`3,031–3,066 QPS`) came from runs with the query result cache enabled and likely reflect result-cache hits rather than uncached execution.
- The `14.3x` monthly cloud-storage savings ratio divided ClickHouse on hot SSD (`$226` at 10 TB) by TrajectDB on object storage (`$16` at 10 TB) rather than comparing like for like; the like-for-like object-storage comparison in that chart showed `$66` (ClickHouse on GCS) against `$16` (TrajectDB on GCS), and that `$66` figure was computed from ClickHouse's whole-prefix size.
