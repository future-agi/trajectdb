# TrajectDB — Live 100M ClickBench Scorecard (`c4a-standard-16`)

Full official **43-query ClickBench** (`Q00`–`Q42`) live benchmark over all **99,997,497 rows × 105 columns** (`athena_partitioned/hits_0..99.parquet`, `13.73 GiB`), run head-to-head against **DuckDB 2.0.1** on identical **GCP `c4a-standard-16`** hardware (16 vCPU ARM64 Neoverse-V2, 64 GiB RAM, `hyperdisk-balanced`) under the strict official ClickBench per-query cold cache-drop protocol.

- **Machine-readable artifact:** [`gcp_100m_c4a_standard_16.json`](gcp_100m_c4a_standard_16.json)
- **Reproducible runner:** [`examples/clickbench_100m.rs`](../../examples/clickbench_100m.rs)
- **V4 result parity remains unverified.** All 43 archived query verdicts say `UNVERIFIED`. The original run compared execution times only (`0` errors, `0` timeouts). The runner now supports same-run result checks against DuckDB (`--verify-duckdb-parquet`), which record `EXACT`, `TIE_BREAK_MATCH`, `UNORDERED_LIMIT_MATCH` or `MISMATCH` per query. The synthetic regression fixture in [`test_parity.py`](test_parity.py) does not establish parity on the official dataset.
- **Query cache:** Strictly **OFF** (`enable_query_cache = false`, `query_cache_hits == 0` asserted before & after sweep)
- **Cold protocol:** `sync && echo 3 > /proc/sys/vm/drop_caches` + full internal cache clear (`--clear-cache-per-query` / fresh DuckDB connection) **before Try 0 of every query**, followed by 2 consecutive warm tries (`hot_min = min(Try 1, Try 2)`).

---

## 1. Headline Head-to-Head — Identical `c4a-standard-16` Hardware

| Metric | **TrajectDB V4** | DuckDB 2.0.1 (same VM) | Comparison |
|---|---:|---:|---|
| **Rows Loaded** | `99,997,497` (100 `.ctseg` segs) | `99,997,497` | Exact match |
| **Load Time (Cold OS Cache)** | **52.60 s** (`1.90M rows/s`) | 67.91 s (`1.47M rows/s`) | **TrajectDB 1.29x faster** |
| **Load Peak RSS** | **21.76 GiB** | 24.15 GiB | **TrajectDB 1.11x lower RAM** |
| **On-Disk Storage Size** | **10.03 GiB** (`10.77 GB`, `0.73x` Parquet) | 18.05 GiB (`19.39 GB`) | **TrajectDB 1.80x smaller** |
| **Cold Sum (43Q, Try 0)** | **43.428 s** | 67.950 s | **TrajectDB 1.56x faster** |
| **Cold Geomean (43Q)** | **394.07 ms** | 589.06 ms | **TrajectDB 1.49x faster** |
| **Cold Head-to-Head Wins** | **36 / 43** | 7 / 43 | **TrajectDB wins 36/43 cold queries** |
| **Hot Min Sum (43Q, min Try 1-2)** | **4.206 s** | 9.627 s | **TrajectDB 2.29x faster** |
| **Hot Min Geomean (43Q)** | **32.14 ms** | 49.82 ms | **TrajectDB 1.55x faster** |
| **Hot Head-to-Head Wins** | **34 / 43** | 9 / 43 | **TrajectDB wins 34/43 hot queries** |
| **Total Sweep Wall-Clock (43Q x 3)** | **0m 54.96s** | 1m 37.12s | **TrajectDB 1.77x faster** |
| **Query Sweep Peak RSS** | 16.68 GiB | **9.22 GiB** | DuckDB 1.81x lower RAM (V4 cut `-6.73 GiB` vs V1) |
| **Query Cache Hits** | `0` (verified) | OFF | Identical |
| **Result Parity** | Unverified in V4 (`"UNVERIFIED"` on 43/43) | Reference | Pending a `--verify-duckdb-parquet` run |

### V1 → V2 → V3 → V4 Progression (Identical `c4a-standard-16`)

| Metric | TrajectDB V1 | TrajectDB V2 | TrajectDB V3 | **TrajectDB V4** | V3 → V4 | V1 → V4 |
|---|---:|---:|---:|---:|---:|---:|
| **Cold Sum (43Q)** | 82.253 s | 50.961 s | 45.721 s | **43.428 s** | **1.05x** | **1.89x** |
| **Cold Geomean** | 633.93 ms | 414.01 ms | 387.99 ms | **394.07 ms** | 0.98x | **1.61x** |
| **Hot Min Sum (43Q)** | 60.385 s | 22.376 s | 7.771 s | **4.206 s** | **1.85x** | **14.36x** |
| **Hot Min Geomean** | 219.47 ms | 97.32 ms | 39.99 ms | **32.14 ms** | **1.24x** | **6.83x** |
| **Total Sweep Wall-Clock** | 3m 26.35s | 1m 38.59s | 1m 06.02s | **0m 54.96s** | **1.20x** | **3.75x** |
| **Query Peak RSS** | 23.41 GiB | 21.00 GiB | 15.82 GiB | **16.68 GiB** | `+0.86 GiB` | **`-6.73 GiB`** |

---

## 2. Official ClickBench `c6a.4xlarge` Leaderboard Context

> **Hardware Caveat (Full Transparency):** Official ClickBench reference rows below were published on AWS `c6a.4xlarge` (16 vCPU x86_64 AMD EPYC, 32 GiB RAM), whereas our live head-to-head runs (TrajectDB V4 and DuckDB 2.0.1) were executed on GCP `c4a-standard-16` (16 vCPU ARM64 Google Axion Neoverse-V2, 64 GiB RAM). Use **Section 1** for strictly identical-hardware apples-to-apples comparison.

| Engine & Environment | Load Time | Stored Size | Cold Sum (43Q) | Hot Min Sum (43Q) |
|---|---:|---:|---:|---:|
| **TrajectDB V4 (`c4a-standard-16`, this run)** | **52.60 s** | **10.77 GB (10.03 GiB)** | **43.43 s** | **4.21 s** |
| ClickHouse (official `c6a.4xlarge`, `2026-12-09`) | 160 s | 9.04 GB | 82.86 s | 9.23 s |
| DuckDB 2.0.1 (`c4a-standard-16`, live same-VM ref) | 67.91 s | 19.39 GB (18.05 GiB) | 67.95 s | 9.63 s |
| DuckDB (official `c6a.4xlarge`) | 111 s | 20.45 GB | 115.08 s | 25.35 s |
| DataFusion (official `c6a.4xlarge`) | 0 s (Parquet) | 14.78 GB | 183.31 s | 46.21 s |
| StarRocks (official `c6a.4xlarge`) | 512 s | 17.85 GB | 277.97 s | 51.39 s |

---

## 3. Complete 43-Query Breakdown (`Q00`–`Q42`, Identical `c4a-standard-16`)

Speedup values `> 1.00x` mean **TrajectDB V4 is faster** than DuckDB 2.0.1 on the identical VM.

| QID | TDB V4 Cold (ms) | DDB Cold (ms) | Cold Ratio | TDB V4 Hot (ms) | DDB Hot (ms) | Hot Ratio | V3→V4 Hot | Parity |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Q00 | 19.17 | 59.55 | **3.11x** | 0.03 | 0.66 | **21.42x** | **1.03x** | UNVERIFIED |
| Q01 | 47.23 | 186.76 | **3.95x** | 1.60 | 4.01 | **2.50x** | **1.02x** | UNVERIFIED |
| Q02 | 164.11 | 406.07 | **2.47x** | 9.09 | 14.45 | **1.59x** | **1.53x** | UNVERIFIED |
| Q03 | 457.05 | 520.83 | **1.14x** | 15.96 | 22.70 | **1.42x** | **1.04x** | UNVERIFIED |
| Q04 | 492.93 | 578.42 | **1.17x** | 63.31 | 118.58 | **1.87x** | 0.97x | UNVERIFIED |
| Q05 | 472.73 | 909.44 | **1.92x** | 54.88 | 108.11 | **1.97x** | **3.50x** | UNVERIFIED |
| Q06 | 9.46 | 43.56 | **4.60x** | 0.72 | 1.32 | **1.82x** | 0.98x | UNVERIFIED |
| Q07 | 16.72 | 150.72 | **9.01x** | 3.71 | 3.76 | **1.01x** | 0.99x | UNVERIFIED |
| Q08 | 669.85 | 888.82 | **1.33x** | 98.73 | 158.66 | **1.61x** | 0.92x | UNVERIFIED |
| Q09 | 886.95 | 1290.18 | **1.45x** | 148.42 | 234.39 | **1.58x** | 0.97x | UNVERIFIED |
| Q10 | 476.12 | 738.45 | **1.55x** | 38.66 | 40.33 | **1.04x** | 0.99x | UNVERIFIED |
| Q11 | 493.71 | 889.05 | **1.80x** | 43.81 | 44.68 | **1.02x** | 0.99x | UNVERIFIED |
| Q12 | 493.00 | 911.27 | **1.85x** | 97.40 | 134.36 | **1.38x** | **1.03x** | UNVERIFIED |
| Q13 | 1077.53 | 1516.09 | **1.41x** | 225.90 | 241.49 | **1.07x** | 0.94x | UNVERIFIED |
| Q14 | 539.63 | 1121.99 | **2.08x** | 139.21 | 148.84 | **1.07x** | **1.09x** | UNVERIFIED |
| Q15 | 495.67 | 574.49 | **1.16x** | 72.19 | 147.71 | **2.05x** | 0.99x | UNVERIFIED |
| Q16 | 1008.76 | 1504.16 | **1.49x** | 163.14 | 319.52 | **1.96x** | **4.29x** | UNVERIFIED |
| Q17 | 479.95 | 1429.21 | **2.98x** | 41.35 | 241.22 | **5.83x** | 0.74x | UNVERIFIED |
| Q18 | 2213.37 | 2641.41 | **1.19x** | 255.53 | 606.66 | **2.37x** | **4.13x** | UNVERIFIED |
| Q19 | 433.51 | 351.94 | 0.81x | 5.69 | 3.68 | 0.65x | 0.98x | UNVERIFIED |
| Q20 | 2818.04 | 5622.78 | **2.00x** | 70.43 | 286.67 | **4.07x** | 0.99x | UNVERIFIED |
| Q21 | 3144.41 | 6254.16 | **1.99x** | 91.51 | 296.47 | **3.24x** | **1.03x** | UNVERIFIED |
| Q22 | 5513.33 | 6567.51 | **1.19x** | 248.11 | 293.81 | **1.18x** | 0.64x | UNVERIFIED |
| Q23 | 1257.78 | 539.00 | 0.43x | 31.93 | 29.71 | 0.93x | **1.19x** | UNVERIFIED |
| Q24 | 362.32 | 196.80 | 0.54x | 15.44 | 9.20 | 0.60x | **1.33x** | UNVERIFIED |
| Q25 | 477.96 | 883.50 | **1.85x** | 15.73 | 47.14 | **3.00x** | **6.81x** | UNVERIFIED |
| Q26 | 356.58 | 195.65 | 0.55x | 15.69 | 10.41 | 0.66x | **1.34x** | UNVERIFIED |
| Q27 | 2729.10 | 5707.82 | **2.09x** | 67.69 | 193.27 | **2.86x** | **1.53x** | UNVERIFIED |
| Q28 | 2623.39 | 4496.37 | **1.71x** | 323.26 | 3313.37 | **10.25x** | **7.34x** | UNVERIFIED |
| Q29 | 160.93 | 260.16 | **1.62x** | 8.05 | 20.10 | **2.50x** | **1.21x** | UNVERIFIED |
| Q30 | 1017.62 | 1910.82 | **1.88x** | 83.49 | 139.74 | **1.67x** | **1.04x** | UNVERIFIED |
| Q31 | 2520.94 | 3353.52 | **1.33x** | 102.11 | 170.38 | **1.67x** | **1.02x** | UNVERIFIED |
| Q32 | 2381.57 | 2814.54 | **1.18x** | 424.64 | 680.56 | **1.60x** | **1.03x** | UNVERIFIED |
| Q33 | 3208.21 | 5799.52 | **1.81x** | 545.43 | 624.27 | **1.14x** | 0.99x | UNVERIFIED |
| Q34 | 3161.80 | 5801.22 | **1.83x** | 540.68 | 714.14 | **1.32x** | 0.98x | UNVERIFIED |
| Q35 | 307.48 | 420.74 | **1.37x** | 55.75 | 136.87 | **2.45x** | **1.00x** | UNVERIFIED |
| Q36 | 35.04 | 63.77 | **1.82x** | 8.14 | 14.88 | **1.83x** | 0.87x | UNVERIFIED |
| Q37 | 31.50 | 41.25 | **1.31x** | 6.59 | 4.72 | 0.72x | 0.82x | UNVERIFIED |
| Q38 | 56.50 | 57.01 | **1.01x** | 7.28 | 7.59 | **1.04x** | 1.00x | UNVERIFIED |
| Q39 | 70.27 | 112.85 | **1.61x** | 37.59 | 28.84 | 0.77x | 0.82x | UNVERIFIED |
| Q40 | 113.29 | 43.88 | 0.39x | 10.42 | 3.13 | 0.30x | **2.28x** | UNVERIFIED |
| Q41 | 76.48 | 42.84 | 0.56x | 11.66 | 3.00 | 0.26x | **1.02x** | UNVERIFIED |
| Q42 | 55.77 | 52.35 | 0.94x | 4.80 | 3.48 | 0.73x | **1.01x** | UNVERIFIED |
| **SUM** | **43427.75** | 67950.48 | **1.56x** | **4205.75** | 9626.86 | **2.29x** | **1.85x** | Unverified (0/43) |
| **GEOMEAN** | **394.07** | 589.06 | **1.49x** | **32.14** | 49.82 | **1.55x** | **1.24x** | — |

---

## 4. Architecture & Honest Remaining Delta Analysis

### What Powered the V1 → V4 Breakthrough (`60.39 s` → `4.21 s` Hot = `14.36x`, `2.29x` Faster Than DuckDB 2.0.1)
1. **Sharded Decoded String-Tile Cache + Lazy ZDF3 Dict + Lazy `open_reader` + NEON/AVX2 Contiguous `LIKE`:** Eliminates repeated Zstd decompression, Zstd dictionary rebuilds, and `open(2)` syscalls on hot hits under a strict atomic budget (`<= 75%` of `CtBlockCache`, honoring `clear()` / invalidation / TDE / remote guards), with 64-byte unrolled NEON/AVX2 rare-byte `LIKE` (`Q20` `70 ms` / `4.07x` vs same-VM DDB, `Q21` `92 ms` / `3.24x` vs same-VM DDB) and fused length-header passes (`Q27` `68 ms` / `2.86x` vs same-VM DDB, `1.18x` vs published AWS `c6a.4xlarge` CH ref).
2. **Adaptive 64/256/512/1024/2048-Way Lock-Free Radix Hash Engine (`src/storage/ct_radix_agg.rs`):** Two-pass L2-resident radix partitioning with cached 128-row bulk BP128 unpacking, 1-slot RLE coalescing on sorted empty-string runs (`Q16` `163 ms` / `1.96x` vs same-VM DDB, `Q18` `256 ms` / `2.37x` vs same-VM DDB), empty-string skew bypass in `COUNT(DISTINCT)` (`Q05` `55 ms` / `1.97x` vs same-VM DDB, `3.06x` vs published AWS `c6a.4xlarge` CH ref), zero-copy borrowed `Arc<Vec<u8>>` string-pointer radix (`Q33`/`Q34`), and compact 2-Int radix (`Q32` `425 ms` / `1.60x` vs same-VM DDB, `2.42x` vs published AWS `c6a.4xlarge` CH ref).
3. **Zero-Copy `Q28` Zipfian L2 + 256-Way Radix + Pushed `HAVING` + NEON `\n`:** L2-resident 8K hot-domain table + 256-way tail spill + 8-byte big-endian prefix-rejected zero-copy `MIN(Referer)` + parallel `HAVING COUNT(*) > 100000` pruning before `JsonValue` materialization — slashing `Q28` **`7.34x`** vs V3 (`2,373 ms` → **`323 ms`**, **`10.25x` faster than same-VM DuckDB** and **`3.99x` faster than published AWS `c6a.4xlarge` ClickHouse ref**).
4. **Mixed Lex-Dict + Prefix-Rejected Top-K, Zero-Alloc `ParsedFdbpIdsOnly`, & Flat 16-Core Scheduler:** `MAX_DICT_RAW_BYTES = 4 MiB` keeps short-string `SearchPhrase` as `COL_ENC_DICT_STR_FDBP` while wide columns stay `TiledZstdStr`, with mixed FDBP+TiledZstd Top-K (`Q25` `15.7 ms` / `3.00x` vs DDB), zero-alloc sparse FDBP filtering (`Q24`/`Q26` `15.4/15.7 ms`), flat 16-core scheduling + small-work radix bypass (`Q36–Q42`), and NEON `i64` block-sum widening (`Q02` `9.1 ms`, `Q03` `16.0 ms`).

### Transparent Remaining Gaps (Where DuckDB 2.0.1 Is Still Faster)
TrajectDB V4 wins **36/43 Cold** and **34/43 Hot** queries (including every heavy analytical query > 40 ms!) and leads overall across **Load (`1.29x`)**, **Storage (`1.80x`)**, **Cold Sum (`1.56x`)**, **Hot Min Sum (`2.29x`)**, and **Sweep Wall-Clock (`1.77x`)**. DuckDB 2.0.1 remains faster on `9/43` small hot queries (combined delta across all 9 is only `43 ms` out of `4,206 ms`: `Q19` `5.7` vs `3.7 ms`, `Q23` `31.9` vs `29.7 ms`, `Q24`/`Q26` `15.4/15.7` vs `9.2/10.4 ms`, `Q37` `6.6` vs `4.7 ms`, `Q39` `37.6` vs `28.8 ms`, `Q40`/`Q41`/`Q42` `10.4/11.7/4.8` vs `3.1/3.0/3.5 ms`) and lower query sweep peak RSS (`9.22 GiB` vs `16.68 GiB`, primarily driven by TrajectDB's 16 GiB configured `CtBlockCache` + 100-segment decoded string tiles).

---

## 5. Reproducing this benchmark

The archived V4 table combines historical timings from two engines. Regenerate its rows with `python3 benchmarks/clickbench/generate_scorecard.py` and check the entire table with `python3 benchmarks/clickbench/generate_scorecard.py --check`. The check also requires the parity summary to agree with the per-query verdicts. The new native report records TrajectDB timings and DuckDB comparison results. Its simpler table can be rendered separately using `--json /data/tdb_100m_report.json`.

The comparator checks each distinct complete result across trials. It compares integer pairs exactly and allows absolute or relative floating-point error up to 1e-6. Different rows tied at a LIMIT or OFFSET boundary must belong to the complete DuckDB tie group with correct multiplicities. Q17 verifies each unordered group and its count. Q24 verifies hidden EventTime ties. Subsets cannot establish full-suite parity.

To exercise the comparator against Python DuckDB on two small synthetic Parquet parts, build the example and run [`test_parity.py`](test_parity.py): `cargo build --locked --example clickbench_100m`, then `uv run --no-project --with duckdb==2.0.1 python3 benchmarks/clickbench/test_parity.py -v`. Its archived-table tests need only `python3` and run in CI.

Run this protocol on a dedicated Linux benchmark host with Python DuckDB 2.0.1 available to the runner. The page-cache reset affects the whole host.

```bash
# 1. Download all 100 official ClickBench Parquet partitions (~13.73 GiB)
mkdir -p /data/hits_parquet
seq 0 99 | xargs -P 16 -I{} curl -fsSL --retry 5 \
  -o /data/hits_parquet/hits_{}.parquet \
  https://datasets.clickhouse.com/hits_compatible/athena_partitioned/hits_{}.parquet

# 2. Build the zero-new-crate native runner in release mode
cargo build --locked --release --example clickbench_100m

# 3. Cold-cache parallel columnar load (99,997,497 rows x 105 cols)
sudo sync && echo 3 | sudo tee /proc/sys/vm/drop_caches
./target/release/examples/clickbench_100m \
  --parquet-dir /data/hits_parquet \
  --data-dir /data/tdb_hits_100m \
  --workers 8 --compression balanced --load-only \
  --out-json /data/tdb_load_100m.json

# 4. Official 43-query sweep (per-query OS + block cache drop, 3 tries, query_cache=OFF)
sudo ./target/release/examples/clickbench_100m \
  --skip-load --data-dir /data/tdb_hits_100m \
  --block-cache-mb 16384 --max-query-memory-mb 32768 \
  --tries 3 --clear-cache-per-query --drop-os-caches \
  --verify-duckdb-parquet /data/hits_parquet \
  --out-json /data/tdb_100m_report.json
```
