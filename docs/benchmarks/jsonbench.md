# JSONBench

> **Historical measurement**
>
> [Archived scorecard and hardware](https://github.com/future-agi/trajectdb/blob/main/benchmarks/jsonbench/SCORECARD_100M_GCP.md) · [Report dates and source revisions](results-summary.md)
>
> DuckDB ran locally with native JSON and shredded structures via an external harness not committed in this repository. Published ClickHouse results use different hardware. The report distinguishes per-query cache resets from warm trials.

## Interpret the result

The input contains split-line records. Reconcile the loaded population and compare each query result against both representations before interpreting timings.

## Reproduction

From the repository root, download the official Bluesky JSONBench archive (`file_0001.json.gz` through `file_0100.json.gz`), inspect `--help` before allocating storage, and run [`examples/jsonbench_100m.rs`](https://github.com/future-agi/trajectdb/blob/main/examples/jsonbench_100m.rs) with a separate input directory and empty data directory. See [methodology](methodology.md) for checks to record with a fresh run.

<!-- illustrative -->
```bash
mkdir -p ./bluesky_gz
seq -f "%04g" 1 100 | xargs -P 8 -I{} \
  curl -fL "https://datasets.clickhouse.com/bluesky/file_{}.json.gz" \
  -o "./bluesky_gz/file_{}.json.gz"

cargo build --locked --release --example jsonbench_100m
./target/release/examples/jsonbench_100m --help

./target/release/examples/jsonbench_100m \
  --input-dir ./bluesky_gz \
  --data-dir ./tdb_bluesky \
  --compression balanced \
  --load-only

sudo ./target/release/examples/jsonbench_100m \
  --skip-load \
  --data-dir ./tdb_bluesky \
  --tries 3 \
  --clear-cache-per-query \
  --drop-os-caches \
  --out-json ./jsonbench_100m_results.json
```

Record rejected input lines (`32` malformed upstream split-line records across the 100 files, yielding `99,999,968` loaded documents). The [runner](https://github.com/future-agi/trajectdb/blob/main/examples/jsonbench_100m.rs) measures TrajectDB only: the DuckDB comparator harness and parity checker live externally (not committed in this repository), so the DuckDB timings and `5 / 5` parity verdicts in the archived scorecard cannot be regenerated from this repository alone.

## Limits

The report does not pin every implementation or environment detail. Retain raw trials and a separate correctness verdict when repeating this workload.

## Not supported

The historical comparison does not predict latency on other hardware.
