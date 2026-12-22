# TPC-H

> **Verified same-VM measurement (`GCP n2d-standard-32`)**
>
> [Verified artifact (`n2d-standard-32`)](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/gcp_sf10_n2d_standard_32.json) · [Historical `c4a-standard-16` scorecard](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/SCORECARD_SF10_GCP.md) · [Results summary](results-summary.md)
>
> Both TrajectDB and DuckDB 2.0.1 ran on the same `GCP n2d-standard-32` host (32 vCPU AMD EPYC 7B13, 125 GiB RAM, Local SSD) over identical DuckDB-generated SF10 Parquet tables, with the TrajectDB SQL result cache disabled (`query_cache_hits = 0`, recorded for TrajectDB only; the artifact records no DuckDB hit count). The artifact does not record whether Linux OS page caches were dropped before cold trials. It also has no hardware field and names `n2d-standard-32` only in its file name, so the CPU, RAM and SSD detail above is not recorded in it; the only committed hardware record for these `n2d-standard-32` runs is the Multi-Agent artifact's `hardware_spec`.
>
> These results are derived from the TPC-H benchmark and are not comparable to published TPC-H results. See [Deviations from the TPC-H specification](#deviations).

## Verified `n2d-standard-32` summary

- **Exact parity:** **22 / 22 PASS** against DuckDB 2.0.1 (`max_rel_err <= 3.4e-15`). Query Q11 uses the specification scale factor `FRACTION = 0.0001 / SF = 1e-5` (`8,685` rows, with equal-value tie groups normalized on the `ORDER BY value DESC` key).
- **Latency:** TrajectDB cold sum **19,003.719 ms** (643.98 ms geomean) vs DuckDB 2.0.1 **26,901.61 ms** (924.472 ms geomean); hot min sum **1,121.663 ms** (36.693 ms geomean) vs DuckDB 2.0.1 **1,772.796 ms** (68.751 ms geomean). TrajectDB was shorter on **20 / 22 hot** queries (DuckDB was shorter on Q07 and Q09) and on **21 / 22 first-run** queries (DuckDB was shorter on Q22, by 0.965 ms), per the [artifact](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/gcp_sf10_n2d_standard_32.json), which does not record whether OS caches were dropped before the first run.
- **Storage and load:** TrajectDB **2,158,235,238 bytes** (`load_secs: null`, not captured in this `--skip-load` query sweep) vs DuckDB 2.0.1 **2,810,195,968 bytes** (`19.241 s` load). On the earlier measured `c4a-standard-16` run ([SCORECARD_SF10_GCP.md](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/SCORECARD_SF10_GCP.md)), DuckDB loaded SF10 faster (`13.71 s` / `4.08 GiB` load RSS vs TrajectDB `20.67 s` / `9.96 GiB` load RSS).

<a id="deviations"></a>

## Deviations from the TPC-H specification {#deviations}

The TPC-H results on these pages, in the scorecards under `benchmarks/tpch/` and in the README are derived from the TPC-H benchmark and are not comparable to published TPC-H results. The runs do not follow the TPC-H specification and were not audited. TPC Benchmark and TPC-H are trademarks of the Transaction Processing Performance Council.

The runs differ from the specification in these ways:

- **Data types:** `tpch_bench` loads every `DECIMAL` column as a 64-bit binary float (`f64`) and every date as a `'YYYY-MM-DD'` string. By default the parity checker loads DuckDB from the same Parquet files with DuckDB's `DECIMAL` and `DATE` types, so the two engines do different arithmetic, and results are compared within a relative tolerance rather than for exact equality. With `--bench-duckdb` the checker also loads, by default, a second DuckDB setup that stores `DECIMAL` columns as `DOUBLE` (see [Win counts and the second DuckDB setup](#win-counts-and-the-second-duckdb-setup)). The committed artifacts were produced before the following option existed. `check_tpch_parity.py --duckdb-decimal-as-double` loads the DuckDB `DECIMAL` columns as `DOUBLE` instead, so both engines use binary floating point.
- **Data generation:** the tables come from the DuckDB `tpch` extension's `dbgen`, written to Parquet, not from the flat files of the TPC-supplied DBGen.
- **Query parameters:** every query uses the fixed validation substitution parameters. In the current runner, Q11 uses `FRACTION = 0.0001 / SF`; the archived `c4a-standard-16` run used `0.0001` at SF10. The committed artifacts use no random parameters; `tpch_bench --sql-dir` can run `qgen` output with random parameters instead (see [Load time, hardware and query parameters](#load-time-hardware-and-query-parameters)).
- **Execution:** each query runs on its own, in order from Q01 to Q22, and is repeated for the given number of tries. There is no power test, no throughput test with concurrent query streams, and no refresh functions (RF1, RF2).
- **Metrics:** the pages report per-query times, sums and geometric means. They report no TPC-H metric: no QphH@Size and no price/performance.
- **Physical layout:** each table is stored sorted on chosen keys, for example `lineitem` on `l_shipdate, l_orderkey` and `orders` on `o_orderdate, o_orderkey`. In the default co-partitioned mode, `orders` and `lineitem` are also split into disjoint `orderkey` ranges (`P=64` in the `c4a-standard-16` run). The `c4a-standard-16` scorecard reports a run without co-partitioning (`--no-co-partition`) beside it.
- **Answer checks:** results are checked against DuckDB on the same data, not against the TPC-H answer set.
- **Not done:** no ACID tests, no audit and no full disclosure report.

## Interpret the result

Partition alignment affects join work and transfer volume. Compare both cold first trials and warm uncached repetitions.

## Reproduction

From the repository root, generate the SF10 Parquet tables, then run the full 22-query SF10 benchmark and DuckDB parity checker, or use the smaller synthetic 8-query harness for quick local checks. See [methodology](methodology.md).

The first step uses the DuckDB `tpch` extension (`dbgen`) and writes one Parquet file per table, `<dir>/<table>.parquet`. `tpch_bench` and the checker read that layout or `<dir>/<table>/*.parquet`. The export command used for the committed artifacts was not recorded, so this step reconstructs the input rather than repeating a recorded command.

<!-- illustrative -->
```bash
mkdir -p ./tpch_sf10_parquet
python3 - ./tpch_sf10_parquet <<'PY'
import sys

import duckdb

out = sys.argv[1]
con = duckdb.connect()
con.execute("INSTALL tpch")
con.execute("LOAD tpch")
con.execute("CALL dbgen(sf=10)")
for table in ("region", "nation", "supplier", "customer", "part", "partsupp", "orders", "lineitem"):
    con.execute(f"COPY {table} TO '{out}/{table}.parquet' (FORMAT PARQUET)")
PY
cargo build --locked --release --example tpch_bench
./target/release/examples/tpch_bench \
  --sf 10 --parquet-dir ./tpch_sf10_parquet --data-dir ./tdb_sf10 \
  --workers 32 --compression balanced --load-only
sudo ./target/release/examples/tpch_bench \
  --sf 10 --skip-load --data-dir ./tdb_sf10 \
  --tries 3 --clear-cache-per-query --drop-os-caches \
  --out-json ./tpch_sf10_tdb.json
sudo python3 benchmarks/tpch/check_tpch_parity.py \
  --tdb-json ./tpch_sf10_tdb.json --parquet-dir ./tpch_sf10_parquet \
  --bench-duckdb --tries 3 --drop-os-caches \
  --out-json ./tpch_sf10_parity.json
python3 benchmarks/tpch/run_tpch.py --help
```

With `--drop-os-caches`, the parity checker exits with an error if any cache drop fails instead of timing DuckDB on a warm page cache. Its output JSON records the DuckDB-side drop setting, the number of successful drops, and the `tpch_bench` `config` block (including the TrajectDB-side `drop_os_caches` flag) under `config`. The committed `n2d-standard-32` artifact was written before this change and has no `config` block.

### Decide wins, ties and losses {#verdicts}

The committed artifacts hold one cold run and two warm runs per query and engine, so their per-query counts say which engine was faster in that run, not whether the difference exceeds run-to-run noise. The parity checker adds a per-query `verdict` for the hot and cold phases, a `statistics` block, and a `significance` block with the raw per-try times, which the documentation check uses to test published win counts:

- The decision rule is the one in `scripts/check_docs_site.py`, so the checker and the documentation check never disagree. It is a randomization (permutation) test on the ratio of the two engines' geometric-mean times, as in the decision rule of ClickHouse's performance CI. A query is a `win` or `loss` only when the test finds the difference at the 1% level and it is at least 5%.
- A difference of 5% or more that the test does not confirm is `unstable`, and so is a smaller one when the 99th percentile of the permutation distribution exceeds 5%. Otherwise the query is a `tie`. Hot-min stays in the JSON for display only.
- A query that fails parity, or records a Q11 `FRACTION` other than `0.0001 / SF`, is `invalid`. A phase with fewer than `--min-samples` samples per engine (default 5) is `insufficient_samples`, and the `significance` block then leaves that phase out.
- Hot samples are each engine's warm tries after the first. Cold samples are first tries: one per `tpch_bench` process for TrajectDB (`--tdb-json` plus each `--tdb-cold-json`), and one per new DuckDB database instance (`--duckdb-cold-trials`).
- `statistics.claims` says whether the counts support "no significant losses" (`undefeated_supported`: no loss, and no unstable, invalid or under-sampled query; ties allowed) or "N of N wins" (`all_wins_supported`).
- With `check_tpch_parity.py`, the two engines run one after the other on the same machine, not interleaved; the JSON records this as `engines_interleaved: false`. Only the first query of each `tpch_bench` process follows a process restart, so the provenance block records `restart_before_cold: false`. The interleaved driver below removes both limits.

<!-- illustrative -->
```bash
for i in 1 2 3 4; do
  sudo ./target/release/examples/tpch_bench \
    --sf 10 --skip-load --data-dir ./tdb_sf10 \
    --tries 1 --clear-cache-per-query --drop-os-caches \
    --out-json "./tpch_sf10_tdb_cold_$i.json"
done
sudo ./target/release/examples/tpch_bench \
  --sf 10 --skip-load --data-dir ./tdb_sf10 \
  --tries 8 --clear-cache-per-query --drop-os-caches \
  --out-json ./tpch_sf10_tdb.json
sudo python3 benchmarks/tpch/check_tpch_parity.py \
  --tdb-json ./tpch_sf10_tdb.json \
  --tdb-cold-json ./tpch_sf10_tdb_cold_1.json --tdb-cold-json ./tpch_sf10_tdb_cold_2.json \
  --tdb-cold-json ./tpch_sf10_tdb_cold_3.json --tdb-cold-json ./tpch_sf10_tdb_cold_4.json \
  --parquet-dir ./tpch_sf10_parquet \
  --bench-duckdb --tries 8 --duckdb-cold-trials 5 --drop-os-caches \
  --out-json ./tpch_sf10_parity.json
python3 scripts/gen_tpch_tables.py --json ./tpch_sf10_parity.json
```

`benchmarks/tpch/run_interleaved.py` interleaves the two engines and restarts both for every trial. For each of `--rounds` rounds (default 5) and each query, it starts one new `tpch_bench --skip-load --queries <N>` process and one new DuckDB process. TrajectDB goes first in even rounds and DuckDB in odd rounds. With `--drop-os-caches` it drops the page cache before each process starts, and each process drops it again after opening its database. Each process runs `--tries` tries (default 3). Its first try is one cold sample and the later tries are hot samples, so a query gets `--rounds` cold samples and `--rounds × (--tries − 1)` hot samples per engine. Opening the database or connecting is recorded apart as `startup_ms`, not added to the cold samples. Parity compares the first round's results, and a row count that changes between rounds fails parity; a DuckDB result digest that changes between rounds is recorded as `result_digest_stable: false`. The verdicts, claims, `significance` block and `provenance` block come from the same functions as in `check_tpch_parity.py`. The report records `engines_interleaved: true` and `restart_before_cold: true` for both engines. Each trial's `tpch_bench` report is kept in `--runs-dir` (default `<out-json stem>_runs/` next to the report) and its sha256 is in the provenance block. Under `benchmarks/<suite>/results/` only result files and known run inputs may be committed, so the driver refuses a trial-report directory there: when the report is written as `benchmarks/tpch/results/<YYYYMMDD>/<machine>.json`, pass a `--runs-dir` outside `benchmarks/` and keep the trial reports with the run's other records. The summary's sums and geometric means leave out invalid queries, as `scripts/gen_tpch_tables.py` does, and list them in `summary.invalid_queries_excluded`. Per-query `cold_ms` is the median of the cold samples and `hot_min_ms` the lowest hot-try time; both are for display only.

<!-- illustrative -->
```bash
sudo python3 benchmarks/tpch/run_interleaved.py \
  --tpch-bench ./target/release/examples/tpch_bench --data-dir ./tdb_sf10 \
  --parquet-dir ./tpch_sf10_parquet --sf 10 --rounds 5 --tries 3 --drop-os-caches \
  --out-json ./tpch_sf10_interleaved.json
python3 scripts/gen_tpch_tables.py --json ./tpch_sf10_interleaved.json
```

The parity checker also writes a `provenance` block in the layout of `benchmarks/schema/bench_result_v2.json`. It records the checker's commit, and the `tpch_bench` binary's sha256, build commit and Cargo profile from the `invocation` block that `tpch_bench` writes. It also records each process's argv with home directories and bucket names hidden, the host, the DuckDB version with its `threads` and `memory_limit` settings, each engine's cold protocol, the TrajectDB result-cache counters, and the sha256 of every input file. The `--tdb-json` run and every `--tdb-cold-json` run must record the same binary sha256 and build profile, their argv, and a build commit equal to the checker's commit, because their samples are pooled; otherwise the block names no binary and no build profile, lists the reasons as `binary_problems`, and fails the schema. Run `tpch_bench` and the checker from the same clean checkout. Each query also records a `result_digest` for each engine: the sha256 of its result rows, independent of row order. A digest identifies one engine's exact result across runs; the parity check, which allows a small floating-point tolerance, decides whether the two engines agree. A results file committed as `benchmarks/tpch/results/<YYYYMMDD>/<machine>.json` must pass that schema, so a run with an unrecorded fact cannot be committed as a result. An older run without the block may be kept for the record as `benchmarks/<suite>/results/history/<YYYYMMDD>/<machine>.json`, unchanged, when the suite's `results/history/index.json` lists it with the reason it is not evidence (`"not evidence: <defect>"`). `scripts/check_docs_site.py` reports a history file that is not listed, and any benchmark table row that links one: history backs no published figure.

`scripts/gen_tpch_tables.py` prints the per-query table and summary from a results JSON. It marks invalid queries and leaves them out of the counts, sums and geometric means. For the archived `c4a-standard-16` file, which does not record the Q11 fraction, pass `--trajectdb-key trajectdb_copart_p64 --invalid 'Q11:ran with FRACTION 0.0001 at SF10 and returned 0 rows'`. The `c4a-standard-16` tables on the scorecard pages publish the 15 December 2026 documented-protocol repeat 1 run (`benchmarks/tpch/runs/2026-12-15-c4a/documented-protocol/parity_rep1.json`), where `Q11` ran with `FRACTION = 0.0001 / SF` (`8,685` rows); `scripts/test_gen_tpch_tables.py` checks every time, ratio, row count and error figure in them against that file.

### Win counts and the second DuckDB setup

With `--bench-duckdb`, the checker loads DuckDB twice from the same Parquet files and times every query on both setups:

- `duckdb_2_0_1`: tables created with `CREATE TABLE ... AS SELECT * FROM read_parquet(...)`, which keeps the Parquet row order and, unless `--duckdb-decimal-as-double` casts them to `DOUBLE`, the Parquet `DECIMAL` columns.
- `duckdb_2_0_1_same_design`: the physical design `tpch_bench` gives TrajectDB, with `DECIMAL` columns stored as `DOUBLE` and rows sorted on the TrajectDB sort keys (for example `lineitem` on `l_shipdate, l_orderkey`). Integer and `DATE` columns keep their Parquet types.

Both setups must return the TrajectDB rows within the parity tolerance; a mismatch on either fails the run. The summary records three kinds of win count for TrajectDB:

- `hot_wins_vs_duckdb` and `cold_wins_vs_duckdb` compare each query with the first setup only, as in earlier artifacts.
- `hot_wins_vs_duckdb_best_setup` and `cold_wins_vs_duckdb_best_setup` compare each query with the faster of the two setups.
- `hot_wins_vs_duckdb_best_setup_ci95` counts a query only when it is a best-setup hot win and the 95% bootstrap interval of the ratio of median hot times (TrajectDB over the faster setup) also lies below 1, so it never exceeds `hot_wins_vs_duckdb_best_setup`. It needs at least 10 hot runs from each engine (`--tries 11` on both tools) and is null otherwise. Each query records its ratio and interval under `hot_median_ratio_vs_duckdb_best_setup`.

`scripts/check_docs_site.py` accepts a documented win count only if it equals the strictest count the linked artifact records: the interval count when present, then the best-setup count, then the first-setup count. A first run is called cold only when the artifact records an OS cache drop. A table row of the README or the results summary that links a registered artifact is also checked against its `significance` block ([Decide wins, ties and losses](#verdicts)), whose DuckDB samples come from the first setup. Pass `--no-duckdb-same-design` to time the first setup only.

### Load time, hardware and query parameters

A query sweep run with `--skip-load` records `load_secs: null`. Write the load-only run's report with `--out-json` and pass it to the checker with `--tdb-load-json`. The checker copies its `load_secs`, which covers the ingest, any `OPTIMIZE` and the final flush that builds every index, after checking that both reports record the same `table_rows`. The checker also records the CPU model, logical CPU count, memory and OS of its host under `config.hardware_spec`, and `--instance-type` as given.

`tpch_bench --sql-dir <dir>` runs `<dir>/<n>.sql` for each selected query instead of the built-in text, for example `qgen` output with random substitution parameters, converted to SQL that both engines accept. Leading `--` comment lines, such as the seed banner and template header that `qgen` writes, need not be removed: `tpch_bench` and the checker read the kind of each statement after them and skip a piece that holds only comments. `--qgen-seed` records the seed in the report's `config`, and each query's `sql` field records the text that ran; the checker replays that text on DuckDB. A win count holds for the 22 queries only when it holds for the validation parameters and for every seed that was run.

<!-- illustrative -->
```bash
./target/release/examples/tpch_bench \
  --sf 10 --parquet-dir ./tpch_sf10_parquet --data-dir ./tdb_sf10 \
  --workers 32 --compression balanced --load-only --out-json ./tpch_sf10_load.json
sudo ./target/release/examples/tpch_bench \
  --sf 10 --skip-load --data-dir ./tdb_sf10 \
  --tries 11 --clear-cache-per-query --drop-os-caches \
  --out-json ./tpch_sf10_tdb.json
sudo python3 benchmarks/tpch/check_tpch_parity.py \
  --tdb-json ./tpch_sf10_tdb.json --tdb-load-json ./tpch_sf10_load.json \
  --parquet-dir ./tpch_sf10_parquet --bench-duckdb --tries 11 --drop-os-caches \
  --instance-type n2d-standard-32 --out-json ./tpch_sf10_parity.json
```

## Fair protocol

The first [Reproduction](#reproduction) commands take one cold trial per query and the minimum of the later trials; [Decide wins, ties and losses](#verdicts) adds repeated cold trials and a permutation-test verdict. The fair protocol is opt-in. Without its flags, `tpch_bench` and `check_tpch_parity.py` behave as before, and the committed artifacts can still be reproduced with the first [Reproduction](#reproduction) commands. No `tpch_bench` flags were added: the fair protocol uses the existing `--skip-load`, `--queries`, `--tries`, `--sf`, `--no-rows` and `--out-json`.

| Topic | `check_tpch_parity.py` (no `--fair-protocol`) | Fair protocol |
|---|---|---|
| Timed region | DuckDB: `con.execute()` + `fetchall()` + `norm_val()` on every value, in Python. TrajectDB: query plus native row materialisation, with no Python conversion. | Both engines: query plus materialisation of the full result in process memory, with no client-language conversion (see [Timing scope](#timing-scope)). |
| Cold | TrajectDB: block cache cleared in a process that stays open. DuckDB: new connection in the same Python process. | Each cold sample starts a new process for each engine after `sync` and `echo 3 > /proc/sys/vm/drop_caches`. Open time is reported separately as `open_ms`. |
| Samples | One cold sample per query unless `--tdb-cold-json` / `--duckdb-cold-trials` add more; hot samples are the tries after the first, and `hot_min_ms` is their minimum. | `--cold-samples` and `--hot-samples` per query and engine (default and minimum 10 each; 0 skips that temperature). The engine order alternates per sample. |
| Physical design | DuckDB tables in Parquet (dbgen) order. TrajectDB `orders` and `lineitem` in 64 order-key range shards (at SF10), each sorted by `(date, orderkey)`. With `--bench-duckdb` the checker also times the `duckdb_2_0_1_same_design` copy (`DECIMAL` as `DOUBLE`, rows sorted on the TrajectDB sort keys) for the `*_best_setup` counts. | `--duckdb-clustered` also loads a DuckDB copy in the `tpch_bench` sort order. Each query and temperature is compared with the DuckDB copy that has the lower median. |
| DuckDB file | System temporary directory. If that is `tmpfs`, a page-cache drop does not evict it. | `--duckdb-dir`, on the same filesystem as the TrajectDB data. |
| Result | Per-query `verdict` from a permutation test (`win`, `tie`, `loss`, `unstable`, `invalid` or `insufficient_samples`; see [verdicts](#verdicts)); hot-min is for display only. The summary's `cold_wins_vs_duckdb` and `hot_wins_vs_duckdb` still count the lower single timing, and the `*_best_setup` counts compare it with the faster DuckDB setup. `hot_wins_vs_duckdb_best_setup_ci95` also needs the 95% bootstrap interval of the median hot-time ratio to lie below 1. | 95% bootstrap interval of the median ratio per query; `WIN`, `LOSS` or `INCONCLUSIVE`, with no tolerance band. |

The fair protocol's verdicts are uppercase (`WIN`, `LOSS`, `INCONCLUSIVE`, `INVALID`) and come from a bootstrap interval, not from the permutation test.

### Run the fair protocol

Requirements: Linux, Python with `duckdb` and `pyarrow`, and root or passwordless sudo for `sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'`. The cache drop is the only step that uses sudo; both engines run as the calling user. If a drop fails, the driver or the checker stops with exit status 2. Both try one drop before any loading or timing. `bash benchmarks/tpch/run_fair_protocol.sh --help` lists all options.

<!-- illustrative -->
```bash
cargo build --locked --release --example tpch_bench
./target/release/examples/tpch_bench \
  --sf 10 --parquet-dir ./tpch_sf10_parquet --data-dir ./tdb_sf10 \
  --workers 32 --compression balanced --load-only
bash benchmarks/tpch/run_fair_protocol.sh \
  --parquet-dir ./tpch_sf10_parquet \
  --tdb-data-dir ./tdb_sf10 \
  --tdb-bin ./target/release/examples/tpch_bench \
  --sf 10 \
  --cold-samples 10 --hot-samples 10 \
  --out ./tpch_sf10_fair.json
```

The driver:

1. Records the environment: `uname -a` (with the host name replaced by `<host>`), kernel, `lscpu` model and core counts, `nproc`, memory, transparent huge pages, CPU governor, the mount and disk model of the TrajectDB data directory and of the DuckDB directory, the DuckDB, pyarrow and Python versions, and the `sha256` and checkout git sha of the `tpch_bench` binary. These go into `environment` in the output JSON.
2. Runs `tpch_bench --skip-load --tries 1` once over all 22 queries (the reference run) and writes `<out>.tdb_reference.json`. That file supplies the exact SQL text of each query, including the Q11 `FRACTION` literal, and the rows used for the parity check.
3. Runs `check_tpch_parity.py --fair-protocol`, which loads DuckDB, checks parity without timing it, then collects the samples and writes the output JSON after each query.

The checker can also be run directly against an existing reference run:

<!-- illustrative -->
```bash
python3 benchmarks/tpch/check_tpch_parity.py --fair-protocol \
  --tdb-json ./tpch_sf10_fair.tdb_reference.json --parquet-dir ./tpch_sf10_parquet \
  --tdb-bin ./target/release/examples/tpch_bench --tdb-data-dir ./tdb_sf10 \
  --duckdb-dir ./duckdb_fair --duckdb-clustered \
  --cold-samples 10 --hot-samples 10 --out-json ./tpch_sf10_fair.json
```

### Fair protocol flags

`check_tpch_parity.py --fair-protocol --help` prints the same list.

| Flag | What it changes |
|---|---|
| `--fair-protocol` | Selects the fair protocol. Without it the checker runs the flow described in [Reproduction](#reproduction), unchanged. |
| `--tdb-json` | Reference `tpch_bench` JSON, written with rows. Supplies the SQL text, the parity rows and the scale factor. |
| `--tdb-bin`, `--tdb-data-dir` | The `tpch_bench` binary and the loaded TrajectDB directory used for every TrajectDB sample. |
| `--duckdb-dir` | Where the DuckDB database files are created. Put it on the same filesystem as `--tdb-data-dir`; the output records `duckdb_dir_same_filesystem_as_trajectdb_data`. The files are removed after the run unless `--keep-duckdb-files` is given. |
| `--cold-samples N` | Cold samples per query and engine (default 10; 0 skips cold; 1 to 9 is rejected unless `--allow-few-samples` is given). Before each cold sample the page cache is dropped, then a new engine process opens the database and runs the query once. |
| `--hot-samples N` | Hot samples per query and engine (default 10; 0 skips hot; 1 to 9 is rejected unless `--allow-few-samples` is given). Each hot sample is a new engine process that runs the query `--hot-warmups` times untimed, then once timed. The page cache is not dropped. |
| `--allow-few-samples` | Smoke tests only. Accepts 1 to 9 samples. Every `verdict` of the run is then `INCONCLUSIVE`, the timing result moves to `timing_verdict`, and `undefeated` is `false`. The output records `config.allow_few_samples`. With so few samples the bootstrap interval is narrow or a single point, so it cannot support a `WIN` or `LOSS`. |
| `--hot-warmups N` | Untimed runs before each hot sample, in the same process (default 1). |
| `--duckdb-clustered` | Also loads a DuckDB copy with every table created by `ORDER BY` on the `tpch_bench` sort keys: `lineitem` on `l_shipdate, l_orderkey`, `orders` on `o_orderdate, o_orderkey`, `partsupp` on `ps_partkey, ps_suppkey`, the other tables on their primary key. Both DuckDB copies are reported. |
| `--duckdb-cluster-shards N` | Optional, with `--duckdb-clustered`. Groups `orders` and `lineitem` by the same order-key range shard `tpch_bench` uses (`min(max(key - 1, 0) * N div max_orderkey, N - 1)`) before the sort key, which gives DuckDB the `tpch_bench` row order (`64` at SF10). That splits the date order into N runs, which can reduce DuckDB's min/max pruning on date filters, so the default 0 (one global sort) is the protocol's clustered copy. |
| `--bootstrap-resamples N` | Bootstrap resamples per query and temperature (default and minimum 10,000). |
| `--bootstrap-seed N` | Seed of the bootstrap generator (default fixed; recorded in `config.bootstrap.seed`). |
| `--tdb-arg=ARG` | Extra argument for every `tpch_bench` sample process, for example `--tdb-arg=--block-cache-mb --tdb-arg=16384`. Flags the protocol sets itself (such as `--queries`, `--tries`, `--sf`) are rejected. |
| `--env-item KEY=VALUE` | A fact recorded under `environment`; the driver passes the environment this way. |
| `--sample-timeout-secs S` | Timeout for one sample process (default 1800). |
| `--keep-duckdb-files` | Keeps the DuckDB database files after the run. |

### Timing scope

The output JSON states the scope of each engine under `timing_scope`.

- **TrajectDB** (`timing_scope.trajectdb`): `tpch_bench` starts its timer before `execute_tpch_sql()` and stops it when the `QueryResult` returns (`run_query_phase` in `examples/tpch_bench.rs`). The timed region runs `TrajectDb::query()` for every statement (Q15: `CREATE VIEW`, `SELECT`, `DROP VIEW`) and materialises all result rows as `Vec<Vec<JsonValue>>` (`QueryResult.rows` in `src/query/executor.rs`). Process start, the sha256 of the `tpch_bench` binary (`invocation_json`, which reads the whole executable), the data-directory size walk, `TrajectDb::open` (`open_ms`), the block-cache clear and the JSON report are outside it.
- **DuckDB** (`timing_scope.duckdb`): a child process (`check_tpch_parity.py --internal-duckdb-sample`) times `con.execute()` for every statement plus one Arrow fetch of the `SELECT` result, `fetch_arrow_table()` or, where only that exists, `to_arrow_table()`. The method used is recorded in `timing_scope.duckdb_arrow_fetch_methods`. The fetch materialises all result rows in a `pyarrow.Table`. Process start, `import duckdb`, `import pyarrow`, `duckdb.connect()` (`open_ms`) and freeing the table are outside it. The child does not convert rows to Python objects.
- Only `query_ms` decides the verdict. `open_ms` is reported for each engine (`open_ms_median` and the raw samples) and is not compared.
- Parity is checked separately, without timing: each DuckDB copy runs each query once with `fetchall()` and `norm_val()`, and `compare_rows()` checks the rows against the reference run.
- Building Arrow column buffers is expected to cost less than building TrajectDB's row-wise `JsonValue` values; this has not been measured.

### Statistics and verdict

For each query and each temperature (`cold`, `hot`):

- `trajectdb_median_ms` and `duckdb_variant_medians_ms` are the median `query_ms` of each engine and DuckDB copy. `duckdb_variant` is the DuckDB copy with the lower median; a tie goes to `duckdb_dbgen_order`. `duckdb_median_ms` is its median.
- `speedup` is `duckdb_median_ms / trajectdb_median_ms`. Above 1.0, TrajectDB took less time.
- `ci95_low` and `ci95_high` are a 95% percentile bootstrap interval of that ratio. The samples of each engine are resampled independently, with replacement, 10,000 times by default, with a fixed seed, in pure Python.
- `verdict` is `WIN` if `ci95_low > 1.0`, `LOSS` if `ci95_high < 1.0`, and `INCONCLUSIVE` otherwise. There is no tolerance band: a loss of any size whose interval lies below 1.0 is a `LOSS`. If a DuckDB copy fails result parity on the query, `verdict` is `INVALID` and the timing result moves to `timing_verdict`. With `--allow-few-samples`, or fewer than 10 samples per engine, `verdict` is `INCONCLUSIVE` (or `INVALID` on a parity failure), the timing result moves to `timing_verdict` and `verdict_note` says why.

`summary.cold` and `summary.hot` count `wins`, `losses`, `inconclusive` and `invalid`. `undefeated` is `true` only when `wins` is 22 for that temperature. The DuckDB copy is chosen on medians and the interval is computed against that copy only; the raw samples of every copy are kept in `samples`, so a stricter rule, such as a `WIN` against every copy, can be recomputed from the output.

The output also holds `config` (sample counts, cold and hot definitions, bootstrap settings, rules, the DuckDB `threads`, `memory_limit` and `preserve_insertion_order` settings, the reference run's `tpch_bench` `config`), `environment`, `duckdb_variants` (load time, file size and the `ORDER BY` of each table), and per query the `parity` of each DuckDB copy. `completed` is `false` until the last query is written. Exit status: 0 done, 1 parity failure, 2 setup error (including a failed cache drop, an unreadable `--tdb-json`, a DuckDB load error and any unexpected error), 3 a sample process failed or wrote an unreadable report.

### Remaining differences

- Between the cache drop and the timed query, the `tpch_bench` process reads its own executable to hash it (so its code pages are in the page cache), walks the data directory to report its size (`measure_disk_breakdown`) and opens the database; the DuckDB child imports `duckdb` and `pyarrow` and opens the database. Either open can read metadata into the page cache before the timed query.
- The default clustered DuckDB copy matches the `tpch_bench` sort keys with one global sort, not the order-key range partitioning (64 shards at SF10). The optional `--duckdb-cluster-shards 64` reproduces the `tpch_bench` row order, up to rows with equal sort keys, but DuckDB still stores each table as one table, not as separate segments per shard.
- Memory budgets are each engine's default: `tpch_bench` sets a 16,384 MiB block cache for datasets of 10 million rows or more, and DuckDB uses its default `memory_limit` (recorded in `config.duckdb_settings`). Use `--tdb-arg=--block-cache-mb --tdb-arg=N` to change the TrajectDB side.
- Hot samples come from separate processes, so each one starts with an empty engine cache and a warm page cache, then runs `--hot-warmups` untimed runs.

### Q11 `FRACTION`

`tpch_bench` substitutes `FRACTION = 0.0001 / SF` into Q11 (`build_tpch_query_sql` in `examples/tpch_bench.rs`). At SF10 the SQL contains `* 0.0000100000`. SF comes from `--sf` or, without it, from the `supplier` row count (10,000 rows per SF). The fair protocol takes the Q11 SQL text from the reference run, passes the reference run's scale factor to every `tpch_bench` sample process with `--sf`, and stops if a sample ran different SQL.

## Limits

Latency depends on CPU architecture, storage I/O and co-partitioning layout. Retain raw trials and a separate correctness verdict when repeating this workload.

Without `--fair-protocol`, `tpch_bench` and the checker time the engines in separate processes: TrajectDB first, then DuckDB. They do not alternate the engines, and the report records no engine order. The [fair protocol](#fair-protocol) alternates the engine order per sample. The checker has no ClickHouse comparator.

## Not supported

Results on `n2d-standard-32` or archived `c4a-standard-16` do not predict latency on other hardware.
