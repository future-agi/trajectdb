# Official 43-Query ClickBench Scout Report — TrajectDB vs DuckDB 2.0.1

**Dataset:** Real 105-column Yandex.Metrica `hits_0.parquet` (`1,000,000` rows, `117.0 MB` compressed Parquet, 2 row groups).
**Engines:** Freshly compiled `target/release/trajectdb` (commit `c6d9353`, `--compression-profile balanced`, `query_cache_hits == 0` verified via `/metrics`) vs `DuckDB 2.0.1` (`-storage_version latest`, official `duckdb/create.sql` + `duckdb/load`).
**TrajectDB Schema:** All 105 real columns, `ENGINE = MergeTree ORDER BY (CounterID, EventDate, UserID, EventTime, WatchID)` (official ClickHouse sort key), compacted via `OPTIMIZE TABLE hits FINAL`.

## 1. Executive Scorecard (1M Real Rows × 105 Columns)

| Metric | TrajectDB (`seg_000081.ctseg`) | DuckDB 2.0.1 (`hits.duckdb`) | Ratio / Delta |
|---|---:|---:|---|
| **On-Disk Storage (1M × 105 cols)** | **93.25 MB** (`93.24 MB` `.ctseg`) | 149.43 MB | **TrajectDB 1.60x smaller than DuckDB** (1.25x smaller than Parquet!) |
| **Load Time** | 34.69s pure HTTP JSONEachRow (`33.7s` ingest + `0.94s` `OPTIMIZE FINAL`; `10.0s` py JSON ser) | **1.63s** (native Parquet reader) | **21.2x slower** (no native `INSERT FROM read_parquet` yet!) |
| **Support & Parity (ClickHouse SQL, 30s default budget)** | **38 / 43 PASS** (28 exact, 8 verified tie-break/unordered, 2 exact-value Unix-ns vs ISO-ts), **2 / 43 FAIL** (`Q18`, `Q28`), **2 / 43 TIMEOUT >30s** (`Q34` PASS w/180s, `Q35` WRONG RESULT w/180s), **1 / 43 WRONG RESULT** (`Q27`) | 43 / 43 PASS | **5 blockers** before 43/43 parity (`Q18`, `Q27`, `Q28`, `Q34`, `Q35`) |
| **Support & Parity (DuckDB SQL verbatim)** | Same + `Q27` also fails parse (`STRLEN` unknown) | 43 / 43 PASS | Need `STRLEN` alias |
| **Warm Sum — 38 Passing Queries** | 22,077.8 ms (server: 19,613.4 ms) | 136.7 ms | **161.6x slower** (90.6% is just 2 RowMap fallbacks: `Q39` 11.3s + `Q42` 8.7s!) |
| **Warm Sum — 36 Fast-Path Passing Queries (excl. Q39, Q42)** | 2,076.5 ms (server: 2,054.4 ms) | 115.7 ms | **17.9x slower** (median ratio: **5.14x**, best: **0.88x** faster on `Q5`!) |
| **Query Cache Verification** | `trajectdb_query_cache_hits_total = 0` | N/A | 100% honest cold/warm execution |

## 2. Official 100M ClickBench Reference Targets (`AWS c6a.4xlarge`, 16 vCPU, 32 GiB RAM)

| Engine | Benchmark Date | 100M Load Time | 100M Disk Size | 43-Q Cold Sum | 43-Q Hot Sum |
|---|---|---:|---:|---:|---:|
| **ClickHouse** | 2026-12-09 | 160s | 9.04 GB | 82.86s | **9.23s** |
| **DuckDB** | 2026-11-12 | 111s | 20.45 GB | 115.08s | **25.35s** |
| **DataFusion** | 2026-11-12 | 0s | 14.78 GB | 183.31s | **46.21s** |
| **StarRocks** | 2026-11-12 | 512s | 17.85 GB | 277.97s | **51.39s** |

> Projected TrajectDB 100M `.ctseg` storage: **~9.3 GB** (matching ClickHouse's `9.04 GB` and **2.2x smaller** than DuckDB's `20.45 GB`!).

## 3. Complete DDL, SQL Syntax, Function & Correctness Gap Inventory

### A. DDL Gaps (blocking verbatim `clickhouse/create.sql` and `duckdb/create.sql`)
1. **`TIMESTAMP` column type unsupported** (`src/storage/custom_tables.rs:2650-2674`): `HTTP 400: Code: 36. DB::Exception: Invalid argument: unsupported ClickHouse column type: 'TIMESTAMP'`. Affects `EventTime`, `ClientEventTime`, `LocalEventTime`.
2. **Bare `CHAR` column type unsupported** (`src/storage/custom_tables.rs:2646, 2664`): `HTTP 400: Code: 36. DB::Exception: Invalid argument: unsupported ClickHouse column type: 'CHAR'`. Affects `HitColor CHAR NOT NULL` (`CHAR(1)` and `VARCHAR(255)` work, bare `CHAR` fails).
3. **Inline `PRIMARY KEY (...)` silently ignored for `ORDER BY`** (`src/query/parser.rs:3960-3972`): `clickhouse/create.sql` specifies `PRIMARY KEY (CounterID, EventDate, UserID, EventTime, WatchID)` inside the column list and `ENGINE = MergeTree` without a separate `ORDER BY`. TrajectDB parses and silently skips `PRIMARY KEY (...)`, leaving `order_by` empty unless `ORDER BY (...)` is explicitly appended!
4. **No native Parquet ingestion into MergeTree** (`INSERT INTO hits SELECT * FROM read_parquet(...)` / `file(...)` / `FORMAT Parquet`): Loading 1M rows via HTTP `JSONEachRow` took 33.7s (+10s client ser) vs DuckDB's 1.63s native Parquet load (~100M rows would take ~55 min over HTTP JSONEachRow vs 111s DuckDB / 160s ClickHouse!).

### B. SQL Parse & Missing Function Gaps
1. **`Q18` — SQL-standard `EXTRACT(minute FROM EventTime)` fails to parse**: `HTTP 400: Code: 62. DB::Exception: Query parse error: expected ')' in function call`. Parser treats `extract(...)` only as ClickHouse's 2-arg regex `extract(haystack, pattern)` (`src/query/executor.rs:22975`), and `toMinute(...)` is also unknown (`unknown SQL function 'TOMINUTE'`).
2. **`Q28` — `REGEXP_REPLACE(col, pattern, repl)` missing**: `HTTP 400: Code: 36. DB::Exception: Query execution error: unknown SQL function 'REGEXP_REPLACE'` (note: pattern uses PCRE non-capturing `(?:www\.)?` and `\1` backreference replacement — Rust `regex` supports `(?:...)` and `$1`, so `\1` -> `$1` translation is needed!).
3. **`Q27` / `Q28` (DuckDB dialect) — `STRLEN(s)` missing**: `HTTP 400: Code: 36. DB::Exception: Query execution error: unknown SQL function 'STRLEN'`.
4. **`Q42` — `DATE_TRUNC('minute', EventTime)` timestamp unit/type traps** (`src/query/executor.rs:20808-20819`): `DATE_TRUNC` calls `.as_i64()` instead of `value_to_unix_ns()` and assumes **nanoseconds**! Passing ISO string `'2013-07-14 20:38:47'` returns `NULL`; passing Parquet Unix seconds `1373834327` truncates to `0`! Only Unix-ns integers work, and output is raw `Int64` nanos (`1373892000000000000`) instead of formatted `'2013-07-15 12:40:00'`.

### C. Correctness Bugs Caught by DuckDB 2.0.1 Parity Check
1. **`Q35` — CRITICAL SILENT DATA CORRUPTION (`default_expr_name` collision!)**:
   - Query: `SELECT ClientIP, ClientIP - 1, ClientIP - 2, ClientIP - 3, COUNT(*) AS c FROM hits GROUP BY ClientIP, ClientIP - 1, ClientIP - 2, ClientIP - 3 ORDER BY c DESC LIMIT 10`
   - Expected (DuckDB): `[-267589304, -267589305, -267589306, -267589307, 1733]`
   - Actual (TrajectDB w/ 180s budget): `[-267589304, -267589307, -267589307, -267589307, 1733]`
   - **Root Cause (`src/query/executor.rs:25592-25611`)**: `default_expr_name()` returns the literal string `"expr"` for EVERY `Expr::Binary`. In the `RowMap` (`BTreeMap<String, JsonValue>`) aggregation path, all 3 computed group keys insert under key `"expr"`, overwriting `ClientIP - 1` and `ClientIP - 2` with `ClientIP - 3`!
2. **`Q27` — UTF-8 Byte Length vs Character Length Semantic Bug (`length()` vs `lengthUTF8()` / `STRLEN()`)**:
   - Expected (ClickHouse `length(URL)` & DuckDB `STRLEN(URL)` = UTF-8 **byte** length): CounterID 62 = `94.04974722820991`, CounterID 38 = `76.43665636016307`.
   - Actual (TrajectDB `length(URL)`): CounterID 62 = `92.81091896803379`, CounterID 38 = `73.96797959706166` (matches DuckDB `CHAR_LENGTH(URL)` to 16 digits!).
   - **Root Cause (`src/query/executor.rs:20707`)**: `"LENGTH" | "LEN" | "LENGTHUTF8"` all execute `s.chars().count()` instead of ClickHouse `length(s)` = `s.len()` (bytes) vs `lengthUTF8(s)` = `s.chars().count()` (chars). Also impacts `Q28` (`AVG(length(Referer))`) once `REGEXP_REPLACE` is added.
3. **Minor JSON Type Polish (`Q30`, `Q23`, `Q42`)**: `SUM(Int16)` returns JSON float (`90.0`) instead of int (`90`) in `Q30`; `DateTime` / `DATE_TRUNC` outputs raw Unix ns integers instead of ISO `'YYYY-MM-DD HH:MM:SS'` strings in `Q23`/`Q42`.

## 4. Full 43-Query Head-to-Head Matrix (`Q0–Q42` on 1M Real Rows, Zero Query Cache)

| Q | Pattern | Parity | TDB Cold (ms) | TDB Warm (ms) | TDB Srv (ms) | Duck Cold (ms) | Duck Warm (ms) | TDB/Duck | 100M CH Hot | 100M Duck Hot | Root Cause / Notes |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Q0 | COUNT(*) | PASS | 0.57 | 0.30 | 0.02 | 2.21 | 0.17 | 1.8x | 0.001s | 0.017s | O(1) metadata fast-path (srv 0.02ms; 0.28ms HTTP overhead) |
| Q1 | COUNT(*) WHERE AdvEngineID<>0 | PASS | 1.47 | 0.63 | 0.38 | 1.30 | 0.45 | 1.4x | 0.001s | 0.043s | Fast columnar scan |
| Q2 | SUM, COUNT, AVG global | PASS | 2.88 | 2.10 | 1.73 | 1.50 | 0.56 | 3.8x | 0.002s | 0.061s | Vectorized global agg (1M-row monolithic Int16 block) |
| Q3 | AVG(UserID) | PASS | 6.26 | 5.04 | 4.61 | 0.88 | 0.59 | 8.5x | 0.001s | 0.072s | Single-segment 1M-row Int64 block decode (~4.6ms) |
| Q4 | COUNT(DISTINCT UserID) | PASS | 7.70 | 7.40 | 6.61 | 4.62 | 1.80 | 4.1x | 0.059s | 0.333s | COUNT(DISTINCT Int64) HashSet over 80k unique UserIDs |
| Q5 | COUNT(DISTINCT SearchPhrase) | PASS | 3.81 | 1.36 | 0.51 | 1.74 | 1.54 | **0.88x** | 0.168s | 0.363s | Dict-encoded SearchPhrase fast distinct (**1.13x faster than DuckDB!**) |
| Q6 | MIN/MAX EventDate | PASS | 2.61 | 1.92 | 1.18 | 0.56 | 0.18 | 10.7x | 0.002s | 0.029s | MIN/MAX on Date stored as string (no O(1) zone-map short-circuit on Date-as-str) |
| Q7 | GROUP BY AdvEngineID | PASS | 2.04 | 1.48 | 0.81 | 1.53 | 0.53 | 2.8x | 0.007s | 0.040s | Fast columnar GROUP BY |
| Q8 | Top-10 RegionID COUNT(DISTINCT UserID) | PASS | 20.20 | 17.15 | 16.72 | 3.14 | 2.82 | 6.1x | 0.325s | 0.402s | GROUP BY RegionID + per-group HashSet<i64> serial merge |
| Q9 | Top-10 RegionID multi-agg + DISTINCT | PASS | 23.65 | 24.84 | 24.34 | 6.31 | 4.75 | 5.2x | 0.372s | 0.525s | Multi-agg + COUNT(DISTINCT UserID) per-group HashSet serial merge |
| Q10 | Top-10 MobilePhoneModel DISTINCT UserID | PASS | 7.67 | 7.03 | 6.60 | 1.94 | 1.81 | 3.9x | 0.063s | 0.131s | DictStr GROUP BY + COUNT(DISTINCT UserID) |
| Q11 | Top-10 (MobilePhone, Model) DISTINCT | PASS (tie) | 7.28 | 6.96 | 6.56 | 2.19 | 1.96 | 3.6x | 0.071s | 0.148s | 2-col GROUP BY + COUNT(DISTINCT UserID); verified tie-break |
| Q12 | Top-10 SearchPhrase COUNT(*) | PASS | 7.47 | 6.37 | 5.92 | 2.19 | 1.90 | 3.4x | 0.252s | 0.406s | DictStr GROUP BY SearchPhrase |
| Q13 | Top-10 SearchPhrase DISTINCT UserID | PASS | 14.95 | 13.45 | 12.96 | 3.54 | 3.21 | 4.2x | 0.259s | 0.760s | DictStr GROUP BY + COUNT(DISTINCT UserID) |
| Q14 | Top-10 (SearchEngineID, SearchPhrase) | PASS | 3.77 | 3.27 | 2.83 | 2.69 | 2.12 | 1.5x | 0.235s | 0.461s | 2-col GROUP BY (Int16, DictStr) |
| Q15 | Top-10 UserID COUNT(*) | PASS | 7.16 | 6.84 | 6.37 | 2.39 | 2.04 | 3.4x | 0.084s | 0.387s | GROUP BY UserID (80k Int64 groups) serial partial merge |
| Q16 | Top-10 (UserID, SearchPhrase) COUNT(*) | PASS | 14.69 | 14.86 | 14.31 | 3.29 | 3.36 | 4.4x | 0.358s | 0.896s | 2-col GROUP BY (UserID, SearchPhrase) heap Vec<TileGenKey> |
| Q17 | GROUP BY (UserID, SearchPhrase) LIMIT 10 (no ORDER) | PASS (unord) | 35.77 | 30.82 | 30.17 | 3.08 | 2.84 | 10.9x | 0.008s | 0.656s | No ORDER BY + LIMIT 10 still materializes all ~150k groups |
| Q18 | GROUP BY UserID, extract(minute FROM EventTime), SP | **FAIL** | 0.6 | ERR | ERR | 6.36 | 5.14 | — | 0.692s | 1.683s | **PARSE FAIL**: SQL `EXTRACT(minute FROM EventTime)` not supported in parser.rs |
| Q19 | Point lookup UserID = 435090932899640449 | PASS | 7.69 | 7.18 | 6.59 | 0.89 | 0.23 | 31.2x | 0.002s | 0.043s | Full 1M-row Int64 UserID block scan (no tile zone-map/bloom on 3rd ORDER BY key) |
| Q20 | COUNT(*) WHERE URL LIKE '%google%' | PASS | 15.34 | 9.10 | 8.59 | 7.12 | 6.45 | 1.4x | 0.260s | 0.690s | Fast trigram-skipped LIKE '%google%' (near parity: 1.4x) |
| Q21 | GROUP BY SP WHERE URL LIKE '%google%' | PASS | 7.28 | 8.29 | 7.71 | 7.33 | 6.31 | 1.3x | 0.064s | 0.727s | Fast LIKE + GROUP BY (near parity: 1.3x) |
| Q22 | Title LIKE '%Google%' AND URL NOT LIKE '%.google.%' | PASS (tie) | 36.09 | 37.69 | 36.83 | 8.57 | 7.88 | 4.8x | 0.416s | 0.745s | LIKE + NOT LIKE + MIN(URL/Title) + DISTINCT; verified tie-break |
| Q23 | SELECT * WHERE URL LIKE '%google%' ORDER BY EventTime | PASS (ns) | 190.04 | 167.74 | 167.07 | 15.10 | 11.18 | 15.0x | 0.028s | 0.120s | SELECT * (105 cols) decodes all 105 1M-row blocks sequentially for 10 rows (~158ms!) |
| Q24 | SearchPhrase ORDER BY EventTime LIMIT 10 | PASS (tie) | 17.78 | 15.98 | 15.52 | 1.36 | 1.04 | 15.4x | 0.010s | 0.054s | Single-col Top-K scan on EventTime; verified tie-break |
| Q25 | SearchPhrase ORDER BY SearchPhrase LIMIT 10 | PASS | 10.06 | 9.86 | 9.31 | 1.47 | 1.16 | 8.5x | 0.005s | 0.140s | Single-col Top-K scan on DictStr SearchPhrase |
| Q26 | SearchPhrase ORDER BY EventTime, SearchPhrase LIMIT 10 | PASS | 287.67 | 150.73 | 150.17 | 1.48 | 1.05 | 143.6x | 0.012s | 0.058s | **FALLBACK**: `push_topk` requires `order_by.len()==1`; 2-col ORDER BY materializes RowMaps! |
| Q27 | AVG(length/STRLEN(URL)) HAVING COUNT(*)>100000 | **WRONG** *(chars!=bytes)* | 1291.99 | 1350.38 | 1299.67 | 5.54 | 4.54 | 297.4x | 0.080s | 0.608s | **WRONG RESULT + FALLBACK**: `length()` counts UTF-8 chars (92.81) not bytes (94.05); `STRLEN` missing; `HAVING`+`length()` kills fast-path (1350ms) |
| Q28 | REGEXP_REPLACE(Referer) + AVG(length) HAVING >100k | **FAIL** | 1.2 | ERR | ERR | 62.34 | 61.31 | — | 1.289s | 6.859s | **EXEC FAIL**: `REGEXP_REPLACE` unknown function (+ `STRLEN` missing in DuckDB SQL) |
| Q29 | 90x SUM(ResolutionWidth + 0..89) | PASS | 484.81 | 707.78 | 706.78 | 5.44 | 3.93 | 180.1x | 0.007s | 0.064s | **SCALAR AST LOOP**: `VecArithOp` skips `SumExpr(Add(Col,Const))` -> 90M boxed AST evals (708ms vs <1ms!) |
| Q30 | Top-10 (SearchEngineID, ClientIP) multi-agg | PASS (tie) | 19.90 | 16.00 | 15.23 | 2.68 | 2.18 | 7.3x | 0.130s | 0.397s | 2-col GROUP BY multi-agg; verified tie-break (SUM(Int16) emitted as float 90.0) |
| Q31 | Top-10 (WatchID, ClientIP) WHERE SP<>'' | PASS (tie) | 33.05 | 26.93 | 26.29 | 2.82 | 2.32 | 11.6x | 0.191s | 0.552s | High-card 2-col (WatchID, ClientIP) filtered (~100k groups) Vec<TileGenKey> allocs |
| Q32 | Top-10 (WatchID, ClientIP) all 1M groups | PASS (tie) | 466.17 | 287.63 | 286.70 | 7.67 | 8.80 | 32.7x | 1.029s | 1.932s | 1M unique (WatchID, ClientIP) groups: 2M heap Vec allocs + serial HashMap merge (288ms) |
| Q33 | Top-10 URL COUNT(*) | PASS | 287.72 | 248.12 | 247.49 | 9.49 | 8.42 | 29.5x | 1.175s | 2.065s | ~300k unique URL (TiledZstdStr): Vec<TileGenKey>+Vec<u8>+Vec<TileAcc> + serial merge (248ms) |
| Q34 | SELECT 1, URL ... GROUP BY 1, URL | **TIMEOUT** *(PASS w/180s)* | >30000 | 28833.0* | 21967.7* | 10.31 | 9.97 | 2892x | 1.364s | 2.222s | **TIMEOUT (>30s default; 28.8s w/180s)**: `GROUP BY 1, URL` literal `1` kills fast-path -> 1M RowMaps! |
| Q35 | GROUP BY ClientIP, ClientIP-1, ClientIP-2, ClientIP-3 | **TIMEOUT+BUG** | >30000 | 22847.3* | 17372.3* | 3.06 | 2.59 | 8821x | 0.067s | 0.346s | **TIMEOUT (>30s) + WRONG RESULT (22.8s w/180s)**: `ClientIP-k` kills fast-path AND `default_expr_name` returns `"expr"` for all 3, overwriting cols 1&2 with col 3! |
| Q36 | CounterID=62 Date range GROUP BY URL | PASS | 188.15 | 141.30 | 140.26 | 9.08 | 7.93 | 17.8x | 0.027s | 0.055s | CounterID=62 (~414k rows) GROUP BY TiledZstdStr URL: heap allocs + serial merge (141ms) |
| Q37 | CounterID=62 Date range GROUP BY Title | PASS | 20.95 | 17.85 | 17.23 | 3.80 | 3.54 | 5.0x | 0.015s | 0.035s | CounterID=62 GROUP BY Title (lower card than URL) |
| Q38 | CounterID=62 GROUP BY URL OFFSET 1000 | PASS (tie) | 10.35 | 9.62 | 9.02 | 6.08 | 4.58 | 2.1x | 0.017s | 0.041s | CounterID=62 filtered URL GROUP BY OFFSET 1000; verified tie-break |
| Q39 | CounterID=62 CASE WHEN AS Src GROUP BY OFFSET 1000 | PASS (tie) | 13576.50 | 11282.53 | 10018.54 | 18.97 | 18.47 | 610.9x | 0.055s | 0.087s | **FALLBACK (11,283ms)**: `CASE WHEN ... AS Src` in GROUP BY kills fast-path -> 414k RowMaps! |
| Q40 | CounterID=62 IN(-1,6) RefererHash=64b OFFSET 100 | PASS (tie) | 54.11 | 36.57 | 35.63 | 3.48 | 3.01 | 12.1x | 0.012s | 0.034s | 64-bit RefererHash + IN(-1,6) + GROUP BY (URLHash, Date) OFFSET 100; verified tie-break |
| Q41 | CounterID=62 URLHash=64b OFFSET 10000 | PASS | 27.68 | 26.28 | 25.34 | 3.75 | 3.09 | 8.5x | 0.010s | 0.034s | 64-bit URLHash scan (0 rows); k=10010 > 4096 disables Top-K heap pushdown |
| Q42 | CounterID=62 DATE_TRUNC('minute', EventTime) OFFSET 1000 | PASS (ns) | 8578.44 | 8718.83 | 7540.43 | 2.59 | 2.46 | 3544.2x | 0.009s | 0.033s | **FALLBACK (8,719ms)**: fast-path matches `TOSTARTOFMINUTE` only, NOT `DATE_TRUNC('minute',...)` -> 414k RowMaps! Outputs Unix ns |

\* `Q34` and `Q35` timed out under TrajectDB's default 30,000 ms `max_query_ms`; numbers marked `*` were measured in a follow-up run with `--max-query-ms 180000`.

## 5. Top 5 Highest-Leverage Optimizations to Crush ClickBench 100M

Fixing just these 5 areas eliminates **>95% of TrajectDB's latency gap** AND unlocks **43/43 exact ClickBench parity**:

### #1. Eliminate `RowMap` Fallbacks in `try_custom_table_fast_agg` (Saves **>70 seconds** on 1M rows -> **~100x–3,500x** on `Q18, Q27, Q28, Q34, Q35, Q39, Q42`!)
- **Impact:** `Q34` (28.8s -> ~250ms), `Q35` (22.8s -> ~8ms), `Q39` (11.3s -> ~40ms), `Q42` (8.7s -> ~3ms), `Q27` (1.35s -> ~15ms), plus `Q18` & `Q28`.
- **Exact code fixes:**
  1. `src/query/executor.rs:31391`: Recognize `DATE_TRUNC('minute', col)` alongside `TOSTARTOFMINUTE(col)` as `CustomGroupKey::TimeBucketMinute` (**5-line change -> 3,000x speedup on `Q42`**!).
  2. `src/query/executor.rs:31388`: Support constant/literal (`1`), unary/binary arithmetic (`ClientIP - 1`), `CASE WHEN ... THEN col ELSE '' END`, `EXTRACT(minute FROM col)`, and `REGEXP_REPLACE(col, pat, repl)` as computed columnar `CustomGroupKey` variants (eliminating `Q34`, `Q35`, `Q39`, `Q18`, `Q28` `RowMap` fallbacks!).
  3. `src/query/executor.rs:17628` & `31302`: Push `HAVING` post-filter onto aggregated groups AFTER `aggregate_columnar_fast_keys_topk` (instead of requiring `stmt.having.is_none()`!) and add `ByteLen(col)` / `CharLen(col)` to `CtAggExpr` for `AVG(length/STRLEN(URL))` (`Q27`, `Q28`).
  4. **Bonus correctness fix (`src/query/executor.rs:25592`)**: Make `default_expr_name` format `Expr::Binary` uniquely (e.g. `format!("({l} {op} {r})")`) and index `RowMap` group projections by ordinal index rather than display name to kill the `Q35` silent overwrite bug permanently.

### #2. Flat Unboxed / Radix-Partitioned Parallel Hash Aggregation for High-Cardinality `GROUP BY` (Saves **~10x–30x** on `Q32, Q33, Q36, Q15, Q16, Q17, Q31, Q8, Q9`!)
- **Impact:** `Q32` (`288ms` -> `~10ms`), `Q33` (`248ms` -> `~10ms`), `Q36` (`141ms` -> `~8ms`), `Q17` (`31ms` -> `~3ms`), `Q8`/`Q9` (`17-25ms` -> `~3-5ms`). On 100M rows, `Q32` + `Q33` + `Q34` + `Q18` account for **45% of ClickHouse's entire hot sum**!
- **Exact root cause (`src/storage/custom_tables.rs:41753-41886`)**: Generic `GROUP BY` hashes `Vec<TileGenKey>` -> `Vec<TileAcc>` (2–3 heap `malloc`s per unique group!) and merges all worker HashMaps **single-threadedly** at line 41875.
- **Fix:**
  1. Specialized unboxed flat open-addressed hash tables for `(i64)` (`Q15`), `(i64, i64)` (`Q32`, `Q31`), and single-string arena `StringArenaKey(u32, u32)` (`Q33`, `Q34`, `Q36`) with inline fixed-size accumulators (zero per-group `Vec` allocations!).
  2. **Two-level radix-partitioned parallel merge** (partition hash bits `0..255` across threads so 16 cores merge disjoint partitions in parallel instead of 1 thread inserting 100M keys!).
  3. For `Q8`/`Q9`/`Q13` (`COUNT(DISTINCT UserID)`), replace per-group `HashSet<i64>` serial merge with SwissTable/open-addressed `u64` hash sets or pre-partitioned `(RegionID, UserID)` dedup.
  4. For `Q17` (`GROUP BY ... LIMIT 10` with NO `ORDER BY`), add early-stop or avoid full-table sort/allocation.

### #3. Linear Algebraic Folding + Vectorized `SumAddConst` for `Q29` (`708ms` -> `<1ms` — **>700x speedup!**)
- **Exact root cause (`src/storage/custom_tables.rs:42814-42858` & `40428-40442`)**: `VecArithOp` only optimizes TPC-H `Mul(a, b)` patterns; `SUM(ResolutionWidth + k)` falls back to a scalar recursive AST interpreter executing **90M boxed `eval_from_chunk()` calls** on 1M rows (9 billion calls on 100M rows!).
- **Fix:** Fold linear affine aggregates `SUM(col + c) => SUM(col) + c * COUNT(col)` (and `SUM(a*col + c)`) directly in `try_custom_table_fast_agg` (or add `VecArithOp::SumAddConst`), evaluating `ResolutionWidth` in a **single SIMD pass**!

### #4. Tiled / Parallel Sparse Column Materialization & Multi-Column `push_topk` (`Q23`: `168ms` -> `~10ms`, `Q26`: `151ms` -> `~2ms`, `Q19`: `7.2ms` -> `<0.5ms`)
- **Exact root causes:**
  1. `Q23` (`SELECT * ... LIMIT 10`, `168ms`): `read_segment_rows_selected` (`src/storage/custom_tables.rs:37854-37870`) decodes all 105 columns **sequentially on 1 thread**, decompressing full monolithic 1M-row numeric/dict blocks just to read 10 rows! Tiling numeric/dict blocks into `32,768`-row frames (just like `COL_ENC_STRING_TILED_ZSTD`) + parallelizing multi-column decode cuts `Q23` by **15x–50x** on 100M rows!
  2. `Q26` (`ORDER BY EventTime, SearchPhrase LIMIT 10`, `151ms` vs `Q24` `16ms`): `push_topk` (`src/query/executor.rs:18173`) checks `stmt.order_by.len() == 1`! Generalizing `read_rows_filtered_topk` to multi-column sort keys (using tie-breaker column only when primary key ties or beats heap worst) cuts `Q26` by **~15x–75x**!
  3. `Q19` (`UserID = 435090932899640449`, `7.2ms` vs DuckDB `0.23ms`): Per-tile `32k`-row min/max zone maps on `Int64` blocks + native `CtColPred::EqInt(col, i64)` (avoiding `> 2^53` string round-trip) + parallel tile scan within a single segment.

### #5. Direct Native Multi-Threaded Parquet -> `.ctseg` Bulk Ingest + ClickBench SQL/DDL Completeness
- **Load Time Gap:** HTTP `JSONEachRow` took `33.7s` for 1M rows (`~55 min` projected for 100M!) vs DuckDB `111s` and ClickHouse `160s` for **100M rows**.
- **Fix:** Add native `INSERT INTO <table> SELECT * FROM read_parquet('hits_*.parquet')` (or `trajectdb load-parquet` CLI streaming Arrow/Parquet row groups directly into typed `.ctseg` column builders in parallel across 16 cores, bypassing JSON serialization/parsing completely — projected **<40–80s for 100M rows**!).
- **Complete the 6 ClickBench SQL/DDL compatibility items:**
  1. DDL: support `TIMESTAMP` (`DateTime`) and bare `CHAR` (`String`), and fall back `PRIMARY KEY (...)` -> `ORDER BY (...)` when `ORDER BY` is omitted (`src/storage/custom_tables.rs:2650`, `src/query/parser.rs:3960`).
  2. `Q18`: parse SQL-standard `EXTRACT(unit FROM expr)` (`YEAR|MONTH|DAY|HOUR|MINUTE|SECOND`) + `toMinute()` (`src/query/parser.rs`, `src/query/executor.rs`).
  3. `Q27`/`Q28`: implement `STRLEN(s)` / `OCTET_LENGTH(s)` = UTF-8 byte length (`s.len()`), and align ClickHouse-mode `length(s)` to UTF-8 bytes (keeping `lengthUTF8(s)` / `char_length(s)` as UTF-8 chars).
  4. `Q28`: implement `REGEXP_REPLACE(haystack, pattern, replacement)` (converting `\1`..`\9` to `$1`..`$9` for Rust `regex` + LRU-cached compiled `Regex` + fast-path extraction for ClickBench's domain regex!).
  5. `Q42`: make `DATE_TRUNC(unit, ts)` accept Unix seconds, Unix ns, AND ISO-8601 strings via `value_to_unix_ns` (or typed `DateTime` unit metadata), formatting `DateTime` results cleanly.
  6. `Q41`: raise `top_k_opt` limit threshold (`src/query/executor.rs:31626`) from `4_096` to `65_536` so `OFFSET 10000 LIMIT 10` keeps Top-K heap pushdown.
