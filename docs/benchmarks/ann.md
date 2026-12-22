# VectorDBBench with Cohere

> **Historical measurement**
>
> [Archived scorecard and hardware](https://github.com/future-agi/trajectdb/blob/main/benchmarks/ann/SCORECARD_COHERE_1M_GCP.md) · [Report dates and source revisions](results-summary.md)
>
> The scorecard reports TrajectDB only. The index measurements call the embedded Rust index in process with a warmed cache. The separate SQL run checked that the result cache had no hits.

## Interpret the result

Compare recall at a fixed probe budget and selectivity. The archived `tiv2_b4_exact` sweep (`1,000,000` × `768`-d vectors, `1,000` queries, `nlist` `2048`) ran in process on a warmed index with a `4` GiB block-cache budget — large enough to keep the full `3,297.0` MiB index in memory alongside `6.1` MiB of structural metadata — and recorded `9,489.3` MiB peak process RSS (`peak_rss_mib`). The archived JSON omits actual post-sweep cache occupancy (`cache_budget_mib` and `post_sweep_cache_bytes` were added to `examples/vectordbbench_cohere_1m.rs` after that run). The separate SQL run uses a `100,000`-vector population and includes SQL execution overhead absent from direct embedded index calls.

## Reproduction

From the repository root, download the official Cohere Medium `1M` Parquet files (`shuffle_train.parquet`, `test.parquet`, `neighbors.parquet`) and run [`examples/vectordbbench_cohere_1m.rs`](https://github.com/future-agi/trajectdb/blob/main/examples/vectordbbench_cohere_1m.rs). Inspect `--help` before allocating storage, and see [methodology](methodology.md) for checks to record with a fresh run.

<!-- illustrative -->
```bash
mkdir -p ./cohere_1m
for f in shuffle_train.parquet test.parquet neighbors.parquet; do
  curl -fL "https://assets.zilliz.com/benchmark/cohere_medium_1m/${f}" -o "./cohere_1m/${f}"
done

cargo run --locked --release --example vectordbbench_cohere_1m -- --help

cargo run --locked --release --example vectordbbench_cohere_1m -- \
  --dataset-dir ./cohere_1m \
  --nlist 2048 \
  --nprobe 16,24,32,48,64,96 \
  --cache-mb 4096 \
  --out-json ./cohere_1m_results.json
```

The [Cohere runner](https://github.com/future-agi/trajectdb/blob/main/examples/vectordbbench_cohere_1m.rs) covers TrajectDB only. The repository has no harness for other engines on this dataset, so the scorecard makes no cross-engine comparison. The local Python ANN harness (`benchmarks/ann/run_ann_bench.py`) is a separate synthetic workload, not the Cohere `1M` benchmark.

## Limits

The report does not pin every implementation or environment detail. Retain raw trials and a separate correctness verdict when repeating this workload.

## Not supported

The historical measurement does not predict latency on other hardware.
