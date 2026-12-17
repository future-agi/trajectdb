# TPC-H SF10 on `c4a-standard-16`, 15 December 2026

These runs measure the `dev` tree at the commit that is public `main` `1ad97161`. They ran on a GCP `c4a-standard-16` VM, the same machine type as the committed [`gcp_sf10_c4a_standard_16.json`](../../gcp_sf10_c4a_standard_16.json), against DuckDB 2.0.1 on the same VM. `environment.txt` records the machine: 16 vCPU Neoverse-V2, 62 GiB, 250 GB `hyperdisk-balanced`, Ubuntu 24.04 with kernel `7.0.0-1021-gcp`. The toolchain was `rustc 1.100.1`.

The data is DuckDB `dbgen(sf=10)` Parquet, 86,586,082 rows, loaded with `tpch_bench --load-only --workers 16 --compression balanced`. That load writes 64 order-key shards and 149 segments, 2.01 GiB in all. Q11 uses `FRACTION = 0.0001 / SF` and returns 8,685 rows. All 22 results match DuckDB in every run below.

## Documented protocol, three repeats

This protocol uses the commands in [`docs/benchmarks/tpch.md`](../../../../docs/benchmarks/tpch.md) with `--tries 3 --clear-cache-per-query --drop-os-caches` on both engines. Files: `documented-protocol/parity_rep{1,2,3}.json`.

| Repeat | TrajectDB cold sum | TrajectDB hot sum | DuckDB cold sum | DuckDB hot sum | Cold wins | Hot wins |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 15.651 s | 0.802 s | 22.338 s | 1.485 s | 21 / 22 | 21 / 22 |
| 2 | 15.655 s | 0.809 s | 22.330 s | 1.478 s | 21 / 22 | 21 / 22 |
| 3 | 15.653 s | 0.802 s | 22.346 s | 1.484 s | 21 / 22 | 21 / 22 |

DuckDB is faster on Q15 hot (35.2 vs 41.4 ms in repeat 1) and on Q22 cold (0.86x to 0.93x) in every repeat.

## Fair protocol

This protocol uses [`run_fair_protocol.sh`](../../run_fair_protocol.sh), described in `docs/benchmarks/tpch.md`, with 10 cold and 10 hot samples per query. Every sample runs in a fresh engine process, and cold samples follow an OS page-cache drop. DuckDB's timed region is `execute` plus one Arrow fetch. A second DuckDB copy is loaded sorted on TrajectDB's sort keys, and each query is compared against the faster DuckDB copy. The verdict is WIN or LOSS only when the whole 95% bootstrap interval of the ratio of medians lies above or below 1.

| Run | Hot warm-ups | Cold: win / loss / inconclusive | Hot: win / loss / inconclusive |
|---|---:|---|---|
| `fair-protocol-1-warmup/fair.json` | 1 | 7 / 14 / 1 | 16 / 5 / 1 |
| `fair-protocol-2-warmups/fair.json` | 2 | 8 / 14 / 0 | 16 / 5 / 1 |

Most cold losses come from the date-sorted DuckDB copy. That copy skips row groups outside a date range, while TrajectDB reads each column of a segment in full. Against the DuckDB copy in `dbgen` order, TrajectDB is faster cold on 18 of 22 queries and hot on 19 of 22. Each `fair.json` holds every sample, the open times, both DuckDB copies' medians and the intervals.
