# TrajectDB SearchBench ("The Hippodrome") Blueprint: 92/92 Queries & Beating Datadog BYOC on 1B S3 Logs

> **Target Benchmark:** [`quickwit-oss/searchbench`](https://github.com/quickwit-oss/searchbench), public run set `hippo-20261105` (`otel_logs_1b`, 1,000,000,000 OpenTelemetry log rows on AWS S3, `m8gd.4xlarge` — 16 vCPU, 64 GiB RAM, 12.5 Gbps NIC).
> **Harness & Ground Truth:** Local 1M real-corpus harness in [`benchmarks/searchbench/`](benchmarks/searchbench/), 100% exact 92/92 oracle in [`oracle_1m.json`](benchmarks/searchbench/oracle_1m.json).

---

## 1. Executive Scorecard & Target Envelope

In `hippo-20261105` (published Dec 2026), **no existing engine executes all 92 queries**, and every engine suffers severe S3 read amplification on at least two query classes:

| Engine | Queries Supported | 57-Shared Cold / Hot Geomean | 57-Shared Cold S3 GETs / Bytes | 1B S3 Storage | Load Wall / Engine CPU |
|---|---:|---:|---:|---:|---:|
| **Datadog BYOC 0.1.36** (Quickwit fork, 64 splits) | 77 / 92 (no fuzzy, no joins) | **515 / 338 ms** | 26.4k GETs / 37.1 GiB | 42.1 GiB | 2,364 s / 26,241 s |
| **ClickHouse 26.10.2.103** (61 parts, PR#17) | 70 / 92 (no BM25, no prox) | **1,343 / 894 ms** | 64.1k GETs / 50.1 GiB | 58.1 GiB | 1,288 s / 9,344 s |
| **OpenSearch 3.8.0** (16 shards, searchable snap) | 83 / 92 (no joins) | 6,089 / 266\* ms | 10.6k GETs / 82.8 GiB | 80.0 GiB | 8,847 s / 50,340 s |
| **DuckDB 2.0.0** (sorted Parquet, no index) | 70 / 92 (no BM25, no prox) | 7,769 / 6,683 ms | 401.6k GETs / — | 24.7 GiB | 1,453 s / 10,057 s |
| **Grafana Loki 3.7.9** (600 s cap, 109.8k objs) | 54 / 56 (Q14, Q29 timeout) | — (excluded) | — | 69.7 GiB | 5,256 s / 31,690 s |
| **TrajectDB Target (`CTIX1` + 48 time-part `.ctseg`)** | **92 / 92 (100%)** | **150–260 / 110–190 ms** | **2.9k–6.0k GETs / 2.8–5.0 GiB** | **~35.0 GiB (`<= 38 GiB`)** | **~900–1,400 s** |

\* OpenSearch's hot runs hit local NVMe file cache (0 S3 GETs) and are not comparable to S3-read hot runs.

**Why TrajectDB wins by 2×–4× cold over Datadog BYOC and 5×–10× over ClickHouse while supporting 92/92:**
We profiled every single query in [`runs/hippo-20261105/s3_requests.json`](benchmarks/searchbench/upstream/runs/hippo-20261105/s3_requests.json) and the real `otel_logs_1m` corpus. Datadog BYOC's `515 ms` cold geomean and `37.1 GiB` cold S3 traffic are dominated by **four fixable architectural bottlenecks** that TrajectDB's `.ctseg` + `.ctidx` (`CTIX1`) design eliminates at the root:

1. **`recent` `ORDER BY Timestamp DESC LIMIT 100` (Q68–Q75): 1,400–1,616 ms, 2.13–2.40 GB/query (17.5 GiB across 8 queries — 47% of all 57-query S3 traffic!)**
   - Datadog's 64 ingest-sharded splits each span all 24 hours, forcing every 30-minute tail query to read the entire 2.13 GB `Timestamp` fast field across all 64 splits.
   - **TrajectDB fix:** 48 time-partitioned `.ctseg` segments (30 min each, ~20.8M rows/seg), internally sorted by `(ServiceName, Timestamp)`. A 30-minute window prunes **47/48 segments** (0 S3 GETs). A 6-hour `ORDER BY Timestamp DESC LIMIT 100` probes the newest 30-minute segment first and early-terminates after 100 hits (**11/12 segments untouched**). Latency drops from **1,480 ms -> 40–100 ms**.
2. **`group_by` minute histogram (Q61–Q65): 1,335–1,513 ms, 2.14–2.40 GB/query (11.0 GiB across 5 queries — 30% of all 57-query S3 traffic!)**
   - Datadog reads the full 2.13 GB `Timestamp` fast field to bucket hits by minute.
   - **TrajectDB fix:** Inside each 30-minute segment sorted by `(ServiceName, Timestamp)`, there are at most `17 services × 30 minutes = 510` contiguous `(row_start, row_end, minute_id)` runs — a **4 KB Minute-Run Table** in the `.ctidx` footer (192 KB across all 48 segments!). `Q61–Q65` count hits per minute straight from posting block skip ranges with **0 bytes of `Timestamp` column read**. Latency drops from **1,420 ms -> 70–170 ms**.
3. **Suffix / Infix / Regex / Fuzzy term-dictionary blowup (Q26 `*tion` = 3,451 ms / 3.33 GB; Q27 `*nnec*` = 3,371 ms / 2.07 GB; Q22–Q24/Q48–Q49/Q59 = UNSUPPORTED in Datadog, 8–16.7 s in ClickHouse)**
   - On `otel_logs`, **76.5% of unique tokens are hex/UUID IDs (`[0-9a-f]+`) and 94.7% have `df <= 5`**, while **only 2,002 unique tokens (0.94%) are pure alphabetic words!** Both Quickwit's flat FST and ClickHouse's 18M-term dictionary drown in hex IDs.
   - **TrajectDB fix:** Two-tier dictionary (**Tier 0** inline hot dict for pure-alpha + `df >= 16` terms, `<150 KB`/seg; **Tier 1** front-coded 64-term Zstd blocks for cold/ID terms) + **Trigram-over-Term-Dictionary index** + **64-bit `block_char_mask` + `(min_len, max_len)`** in every sparse anchor entry. Proven lower bound `popcount(mask(q) & !block_mask) <= d` prunes **100% of pure-hex Tier-1 blocks in RAM with 0 S3 GETs** for `*tion`, `*nnec*`, `c.che`, AND Damerau-Levenshtein `d <= 1, 2`! Latency drops from **3,400 ms -> 80–200 ms**.
4. **BM25 Top-100 (Q33–Q53): 705–1,161 ms (`904 ms` geomean), 1.02–1.33 GB/query in Datadog (0/21 in ClickHouse)**
   - Quickwit downloads the entire **1.0 GB `fieldnorm` column** across all 1B docs for every BM25 query.
   - **TrajectDB fix:** **Block-Max WAND (BMW)** 16-byte skip entries `(max_doc_id, count_m1, doc_bw, tf_bw, flags, block_max_tf, block_min_dl, payload_len)` per 128-doc block + 32K-row tiled Zstd `doc_len` fetched **lazily ONLY for blocks whose upper bound beats the Top-100 heap threshold `θ`**. Cuts S3 bytes from **1,050 MB -> 20–80 MB** and latency from **904 ms -> 140–280 ms**.

---

## 2. Empirical `otel_logs_1m` Corpus Stats & Current TrajectDB v1.12.0 Baseline

### 2.1 Real Dataset (`data/otel_logs_1m/part_000.parquet`)
Sliced directly via HTTP Range-GET (`51 MB` fetched) from `https://public-pme.s3.eu-west-3.amazonaws.com/text_bench/part_000.parquet` using upstream [`lib/slice_parquet.py`](benchmarks/searchbench/upstream/lib/slice_parquet.py):

| Metric | Exact Measured Value on `otel_logs_1m` | Implication for `.ctseg` + `.ctidx` |
|---|---:|---|
| File size (Snappy Parquet, 2 RGs) | **77,153,745 B (73.58 MiB)** | Re-sorted ZSTD 1B copy = 24.7 GiB (DuckDB) |
| Rows / Arrow fields / Leaf cols | **1,000,000** / 16 Arrow / 19 leaf | ClickHouse `create.sql` drops `TimestampTime` -> 15 cols |
| `Timestamp` range | `2025-09-23 00:00:00.000000000` .. `00:00:01.767706264` UTC | Exact `DateTime64(9)` nanosecond timestamps |
| Distinct `ServiceName` | **17** (`cart` 41.7%, `frontend` 32.9%, `email` 7.5%, `payment` 3.4%, `checkout` 2.5%) | RLE inside `(ServiceName, Timestamp)` sort = ~200 B/seg |
| Distinct `SeverityText` / `SeverityNumber` | **6** / **6** | `COL_ENC_DICT_STR_FDBP` = 3 bits/row (~150 MB / 1B rows) |
| Distinct `ScopeName` | **20** (`''` 73.3%, `ValkeyCartStore` 13.6%, `node-logger` 7.9%) | `COL_ENC_DICT_STR_FDBP` = 5 bits/row (~250 MB / 1B rows) |
| Non-empty `TraceId` / Distinct `TraceId` | **266,245** (26.6%) / **125,761** | 32-hex OTel TraceId fits in 16-byte `u128` for zero-alloc joins |
| `Body` byte length | **avg 82.77 B** (raw 82.77 MB), p50=59, p95=300, p99=377, max=1,377 | Trained Zstd dict (`COL_ENC_STRING_TILED_ZDF3`) crushes short JSON logs |
| Non-ASCII `Body` rows | 33,912 (ONLY `'⨯'` U+2A2F and `'µ'` U+00B5) | Neither is ASCII alnum -> 100% identical tokenization across CH/DuckDB/TrajectDB |
| Unique `[a-z0-9]+` tokens (`splitByNonAlpha`) | **212,067** (`total_tokens=11,452,371`, `avgdl=11.452`, `postings=9,817,081`) | `avg_tf = 1.167` -> >90% of postings have `tf == 1` (0-bit TF block!) |
| Token skew | **`pure_alpha = 2,002` (0.94%)**, `hex_like = 162,305` (76.5%), **`df==1: 128,671` (60.7%)**, **`df<=5: 200,794` (94.7%)** | Inline `df==1` postings + Tier-0 alpha/freq dict + `block_char_mask` destroys hex blowup! |

### 2.2 Live TrajectDB v1.12.0 Baseline on `otel_logs_1m` (Without `.ctidx`)
Measured directly on `target/debug/trajectdb` (`v1.12.0`) via [`run_searchbench.py`](benchmarks/searchbench/run_searchbench.py) -> [`baseline_trajectdb_1m.json`](benchmarks/searchbench/baseline_trajectdb_1m.json):

- **Exact ClickHouse DDL (`CREATE TABLE otel_logs ... INDEX text_idx(Body) TYPE text(tokenizer='splitByNonAlpha', preprocessor=lower(Body), support_phrase_search=1) ENGINE=MergeTree ORDER BY (ServiceName, Timestamp)`):** **SUCCEEDED (`HTTP 200`)** with zero modifications! (`CustomTableSchema.indexes` in [`custom_tables.rs:4965`](src/storage/custom_tables.rs#L4965) already parses & persists `CustomIndexDef`, though no `.ctidx` builder or query pushdown exists yet.)
- **SQL Parsing:** **92 / 92 queries parsed (`0 PARSE_ERROR`)!** Array literals `['a','b']`, `count()`, `arrayExists(x -> ...)`, `toStartOfMinute(Timestamp)`, `BETWEEN`, self-`JOIN`, `COUNT(DISTINCT ...)`, and `ORDER BY BM25_SCORE(...) DESC LIMIT 100` all parse natively in [`src/query/parser.rs`](src/query/parser.rs).
- **Execution Parity:** **2 / 92 execute & match [`oracle_1m.json`](benchmarks/searchbench/oracle_1m.json) (`EXACT_MATCH`):**
  - `Q73` (`ServiceName='cart' AND Timestamp BETWEEN ... ORDER BY Timestamp DESC LIMIT 100`): **49.7 ms cold / 0.62 ms hot** (`rows=100`, exact nanosecond match `2025-09-23 00:00:01.767705900`).
  - `Q81` (`ServiceName='cart' AND Timestamp BETWEEN ... LIMIT 100`): **28.1 ms cold / 0.63 ms hot** (`rows=100`).
- **90 / 92 fail strictly on 7 missing SQL functions (`EXEC_ERROR: unknown SQL function`):**
  - `HASTOKEN` (20 queries), `HASANYTOKENS` (19), `TOKENS` (17), `HASALLTOKENS` (14), `MATCHPHRASE` (13), `DAMERAULEVENSHTEINDISTANCE` (6), `MATCHPROXIMITY` (1).
- **Critical Storage Discovery from 1M Run:** Current `.ctseg` size on 1M rows is **64.52 MiB** (20 × ~3.3 MiB uncompacted segments; `OPTIMIZE FINAL` exceeded the default 30 s debug-mode `max_query_ms`), vs `24.7 GiB / 1000 = 24.7 MiB` for sorted ZSTD Parquet. **Why?** `Map(LowCardinality(String), String)` columns (`LogAttributes` = 108.8 MB raw, `ResourceAttributes` = 41.2 MB raw) currently serialize as `COL_ENC_JSON_LINES` ([`custom_tables.rs:14628`](src/storage/custom_tables.rs#L14628)), repeating JSON keys per row. Upgrading `Map(K, V)` to **shredded / columnar `(entry_counts_bp128, keys_dict_bp128, values_zdf3)`** cuts 1B `.ctseg` storage from ~64 GiB down to **~22.0 GiB**!

---

## 3. Exact SQL Functions, Rewrites & Executor Pushdown for ALL 92/92 Queries

### 3.1 Missing SQL Functions (Scalar Fallback + `.ctidx` Pushdown)

Every function MUST have **both** (a) a fast scalar fallback in [`src/query/executor.rs`](src/query/executor.rs) (for memtables, unindexed columns, and non-pushdown expressions) AND (b) zero-scan `.ctidx` pushdown via `CtColPred::Text` in [`extract_custom_ct_predicates`](src/query/executor.rs#L10373):

| Function / Construct | Exact Semantics (100% Parity with Oracle) | Queries Enabled | Pushdown Target (`CtTextQuery`) |
|---|---|---|---|
| `hasToken(col, 't')` | Case-sensitive exact-byte token `'t'` exists in `col` (ASCII alphanumeric and non-ASCII UTF-8 bytes are token bytes; ASCII non-alphanumeric bytes are separators; previously case-folded before exact-case parity) | Q01–Q02, Q14–Q15, Q28–Q31, Q33–Q35, Q51–Q53, Q55, Q61, Q65–Q66, Q70, Q72, Q78, Q80, Q84, Q91 | Case-folded `CtTextQuery::Term(t)` candidate pre-filter + residual exact-case recheck (reads candidate `col` tiles; use `hasAllTokens(col, ['t'])` for the Unicode-folded `df`-only fast count) |
| `hasAllTokens(col, [t1,..])` | All tokens exist in `col` (empty array -> `true`) | Q03–Q05, Q09, Q36–Q38, Q42, Q56, Q62, Q68, Q76, Q88, Q90 | `CtTextQuery::AllTerms(vec)` (rarest-first galloping skip intersection) |
| `hasAnyTokens(col, [t1,..])` | At least 1 token exists in `col` (empty -> `false`) | Q06–Q08, Q29, Q32, Q39–Q41, Q54, Q57, Q60, Q64, Q67, Q69, Q75, Q77, Q83, Q85, Q89 | `CtTextQuery::AnyTerms(vec)` (SIMD 64-bit block bitset union) |
| `matchPhrase(col, 'w1 w2..')` | Contiguous token sequence in `tokens(lower(col), 'splitByNonAlpha')` | Q10–Q12, Q14–Q15, Q43–Q45, Q51, Q63, Q71, Q79, Q86 | `CtTextQuery::Phrase(vec)` (2-stage block-pruned position fetch!) |
| `matchProximity(col, 'w1 w2', slop)` | Exact Lucene/Tantivy `match_phrase` slop: for `[t0, t1]`, `1 <= pos(t1)-pos(t0) <= slop+1` OR `1 <= pos(t0)-pos(t1) <= slop-1`; generalized N-term span edit distance `<= slop` | **Q13** | `CtTextQuery::Proximity { terms, slop }` (2-stage block-pruned position fetch!) |
| `tokens(s, 'splitByNonAlpha')` | Returns `Array(String)` of maximal ASCII `[a-zA-Z0-9]+` runs (when wrapped around `lower(Body)`, maximal `[a-z0-9]+`) | Q16–Q27, Q46–Q50, Q58–Q59, Q74, Q82, Q87, Q92 | Pattern-matched inside `arrayExists` -> ZERO array allocation! |
| `damerauLevenshteinDistance(a, b)` | Unrestricted Lowrance-Wagner Damerau-Levenshtein distance (insert, delete, substitute, adjacent transpose; `dl("ca","abc") = 2`) | **Q22–Q24, Q48–Q49, Q59** | `CtTextQuery::Fuzzy { term, max_edits }` via Tier-0 + `block_char_mask` + DFA |
| `BM25_SCORE(col, 'query')` on custom tables | Exact corpus-wide Okapi BM25 (`k1=1.2, b=0.75`, `idf = ln(1 + (N - df + 0.5)/(df + 0.5))`); supports terms, `"phrases"`, `prefix*`, `term~1`/`term~2` | **Q33–Q53 (all 21 Top-K)** | `CustomTableStore::search_bm25_topk` (Block-Max WAND over `.ctidx`!) |

### 3.2 Zero-Scan Optimizer Rewrites for ClickHouse Token-Lambda Predicates

ClickHouse queries Q16–Q27, Q58–Q59, Q74, Q82, Q87, Q92 express regex/prefix/wildcard/fuzzy as ClickHouse's pigeonhole-prefiltered `arrayExists` idiom:
```sql
WHERE position(lower(Body), 'tion') > 0
  AND arrayExists(x -> endsWith(x, 'tion'), tokens(lower(Body), 'splitByNonAlpha'))
```
In [`collect_custom_ct_predicates`](src/query/executor.rs#L9877), when `Body` has an active `TYPE text(tokenizer='splitByNonAlpha', preprocessor=lower(Body))` index, TrajectDB applies **provably exact equivalence rewrites** (no heuristic approximations!):

1. **`arrayExists(x -> startsWith(x, 'p'), tokens(lower(col), 'splitByNonAlpha'))`** -> `CtTextQuery::Prefix("p")`.
2. **`arrayExists(x -> endsWith(x, 's'), tokens(lower(col), 'splitByNonAlpha'))`** -> `CtTextQuery::Suffix("s")`.
3. **`arrayExists(x -> position(x, 'sub') > 0, tokens(lower(col), 'splitByNonAlpha'))`** -> `CtTextQuery::Infix("sub")`.
4. **`arrayExists(x -> match(x, '^pat$'), tokens(lower(col), 'splitByNonAlpha'))`**:
   - If `pat` is `^lit.*$` (alphanumeric `lit`): lowers to `CtTextQuery::Prefix("lit")` (Q16 `^charg.*$`, Q17 `^ord.*$`, Q18 `^conn.*$`, Q58, Q74, Q82, Q87!).
   - Otherwise: lowers to `CtTextQuery::TokenRegex("^pat$")` (Q19 `^c.che$`, accelerated by required literal trigrams `'che'` + exact length `[5, 5]` + `block_char_mask`!).
5. **`arrayExists(x -> damerauLevenshteinDistance(x, 't') <= d, tokens(lower(col), 'splitByNonAlpha'))`** -> `CtTextQuery::Fuzzy { term: "t", max_edits: d }` (Q22–Q24, Q48–Q49, Q59!).
6. **Redundant Pigeonhole Substring Prefilter Elimination:** When a conjunction contains `G AND T` where `T` is a `CtTextQuery` over `col` and `G` is a sound superset guard (e.g., `position(lower(Body), 'tion') > 0` paired with `Suffix("tion")`, or `(position(lower(Body), 'conne') > 0 OR position(lower(Body), 'ction') > 0)` paired with `Fuzzy("connection", 1)`):
   - Verify symbolically that `T => G` for every alphanumeric token match (trivially true when the substring literal is a required substring of `Prefix`/`Suffix`/`Infix`/`TokenRegex`, OR a valid pigeonhole cover of `Fuzzy`), and **elide `G` completely** so the `Body` column is **NEVER read from S3**!
   - *(Note on Q22 pigeonhole subtlety: in `otel_logs`, if a non-pigeonhole guard ever fails symbolic verification, keep `G` as a post-filter ONLY on the tiny set of matching row IDs returned by `.ctidx` — never fall back to a full scan!)*
7. **Min-Should-Match Folding (Q09, Q42):** Recognize symmetric k-of-n disjunctive `hasAllTokens` clauses (`(A&B) OR (A&C) OR (A&D) OR (B&C) OR (B&D) OR (C&D)`) and fold into `CtTextQuery::MinShouldMatch { terms: [A, B, C, D], min_match: 2 }` — fetching each of the 4 posting lists **once** instead of 3 times and evaluating with a single SIMD vertical counter!

### 3.3 Four Critical Executor Upgrades Beyond `.ctidx`

1. **Vectorized `toStartOfMinute(Timestamp)` Fast Agg (`Q61–Q65`):**
   - Today [`try_custom_table_fast_agg`](src/query/executor.rs#L30696) bails out (`return Ok(None)`) whenever a `GROUP BY` expression is not a bare `Expr::Column`.
   - Add `CustomGroupKey::TimeBucketMinute(col)` to `aggregate_columnar_fast_multi_topk` ([`custom_tables.rs:9084`](src/storage/custom_tables.rs#L9084)). When the segment has a `.ctidx` Minute-Run Table (`Section 7`), count matching posting doc-IDs per minute via range binary search / block popcount with **0 bytes of `Timestamp` column read**!
2. **Reverse-Time Segment Pruning & Early-Stop in `read_rows_filtered_topk` (`Q68–Q75`):**
   - [`read_rows_filtered_topk`](src/storage/custom_tables.rs#L8514) already sparse-materializes only the final `<= limit` rows.
   - Add segment-order scheduling: sort candidate segments by `zone_map[Timestamp].max DESC` (for `DESC`), evaluate the newest segment first, and **stop scanning remaining segments** as soon as the Top-K heap's `k`-th smallest timestamp exceeds the next segment's `zone_map[Timestamp].max`! For Q70/Q71/Q74 (6h window, 12 segments), this prunes **11 of 12 segments** after 1 segment!
   - Similarly for `LIMIT 100` without `ORDER BY` (`Q76–Q83`), evaluate segments sequentially/in small batches and halt as soon as 100 matching rows are collected!
3. **Custom-Table BM25 Top-K Executor (`Q33–Q53`):**
   - Today [`eval_bm25_func`](src/query/executor.rs#L61225) only uses an index for the built-in `spans` table and falls back to per-row `compute_text_bm25_score` on custom tables.
   - Add `try_custom_table_bm25_topk(...)` right beside `try_custom_table_fast_agg` in [`executor.rs:17244`](src/query/executor.rs#L17244), delegating directly to `CustomTableStore::search_bm25_topk(...)` powered by `.ctidx` Block-Max WAND!
4. **Vectorized `.ctidx`-Driven Self-Join (`Q84–Q92`):**
   - Extend [`try_execute_vectorized_ctseg_join_agg`](src/query/executor.rs#L34248) so:
     - Side B (`b.ServiceName = 'payment'` / `'frontend'` / `'cart'`) uses `PgmIndex` / `COL_ENC_DICT_STR_FDBP` zone maps to read ONLY `b`'s contiguous service slice of `TraceId` into a compact `FxHashSet<u128>` (parsing 32-hex OTel `TraceId` directly to 16-byte `u128`, 0 heap Strings; fallback to `FxHashSet<Box<[u8]>>` for non-32-hex strings).
     - Side A (`<CtTextQuery(a.Body)> AND a.TraceId != ''`) evaluates `.ctidx` FIRST -> obtains matching `row_id`s -> sparse-decodes ONLY the `TraceId` tiles containing matching rows -> probes Side B's `u128` set -> counts distinct matching `u128`s!

---

## 4. Exact `.ctidx` (`CTIX1`) On-Disk & S3/GCS Range-GET Format

`.ctidx` sits directly beside each `.ctseg` segment (`seg_000001.ctseg` -> `seg_000001.ctidx`, mirroring `fst_index.rs`'s `tidx_path_for_segment` / `tidx_key_for_segment_key`, with optional KMS AEAD envelope `CTIE` mirroring `TIXE`!). Every posting stores the exact physical `.ctseg` `row_idx: u32` (`0..row_count`), giving **zero doc-ID translation** and direct 64-bit mask alignment with `CT_TILE_ROWS = 32_768` (`256 × 128-doc` posting blocks = 1 `.ctseg` tile!).

### 4.1 File Layout (`CTIX1`)

```text
+------------------------------------------------------------------------------+
| [0..96)      Fixed Header (96 bytes)                                         |
|              magic="CTIX" | version=1 | flags:u32 | seg_id:u64 | col_id:u32  |
|              row_count:u32 | total_tokens:u64 | tier0_terms:u32              |
|              tier1_terms:u32 | tier1_blocks:u32 | pos_enabled:u8 | pad[3]    |
|              offsets[7]: u64 (Sec1..Sec7) | footer_off: u64                  |
+------------------------------------------------------------------------------+
| Section 1:   Tier-0 Hot Dictionary (Zstd(3), ~80–150 KiB/seg!)               |
|              All pure-alpha `[a-z]+` terms AND all terms with `df >= 16`.    |
|              Sorted front-coded entries:                                     |
|                term_bytes | df:u32 | max_tf:u16 | min_dl:u16                 |
|                doc_off:u64 | doc_len:u32 | pos_off:u64 | pos_len:u32         |
|              (Loaded in 1 tiny Range GET or cached with footer! Resolves     |
|               Q01–Q15, Q28–Q45, Q51–Q57, Q60–Q72, Q75–Q80, Q83–Q91 in 0 RTT!)|
+------------------------------------------------------------------------------+
| Section 2:   Tier-1 Cold Dictionary Blocks (64 terms/block, front-coded +    |
|              Zstd(3), cold low-DF hex/numeric/mixed IDs)                     |
|              INLINE `df == 1` OPTIMIZATION:                                  |
|                When `df == 1` (60.7% of all unique terms!), store            |
|                `(doc_id:u32, tf:u8, first_pos:u16)` INLINE in the dict entry |
|                with 0 bytes in Section 4/5 and 0 posting Range GETs!         |
+------------------------------------------------------------------------------+
| Section 3:   Trigram-Over-Term-Dictionary Index (ONLY over Tier-1 terms that |
|              contain >= 1 non-hex char `[g-z]`, OR all Tier-1 terms <= 24B)  |
|              Header: sorted `[u8; 3]` trigram table -> `(off, len)`          |
|              Payload: BP128 delta-encoded `tier1_term_id: u32` + Zstd(3).    |
|              (Resolving `*tion`, `*nnec*`, `c.che` fetches ONLY 1–2 tiny     |
|               trigram lists = <50 KB total across all 48 segments!)          |
+------------------------------------------------------------------------------+
| Section 4:   Doc-ID + TF + Block-Max WAND Postings (128-doc BP128 blocks)    |
|              Per term (`df >= 2`):                                           |
|                [u32 block_count]                                             |
|                [Skip Table: block_count × 16 bytes]  <-- BMW + Galloping!    |
|                  max_doc_id:   u32   (skip-pointer target)                   |
|                  count_m1:     u8    (0..127 -> 1..128 docs)                 |
|                  doc_bw:       u8    (0..32 bits per doc_id delta - 1)       |
|                  tf_bw:        u8    (0 = ALL tf==1!! 0 bytes stored!!       |
|                                       1..16 = BP128 (tf - 1))                |
|                  flags:        u8    (bit0=zstd, bit1=has_pos_block)         |
|                  block_max_tf: u16   (exact max TF in this 128-doc block)    |
|                  block_min_dl: u16   (exact min doc_len in this block)       |
|                  payload_len:  u32   (byte length of this block's payload)   |
|                [Block Payloads: 0..block_count]                              |
|                  first_doc_id: u32 | packed_doc_deltas | packed_tf_m1        |
+------------------------------------------------------------------------------+
| Section 5:   Separate 128-Doc Position Delta Stream (2-Stage Lazy Fetch!)    |
|              Aligned 1-to-1 with Section 4's 128-doc blocks!                 |
|              Per term (`df >= 2` and `support_phrase_search = 1`):           |
|                [Pos Block Offset Table: block_count × u32 rel_offsets]       |
|                [Pos Block 0..block_count-1]:                                 |
|                  BP128 packed position deltas (within each doc: delta - 1;   |
|                  first pos per doc: raw pos; average 4–5 bits/position!).    |
|              ONLY fetched for blocks surviving doc-ID intersection!!         |
+------------------------------------------------------------------------------+
| Section 6:   Tiled Quantized Document Lengths (`doc_len`, 32,768 rows/tile)  |
|              1 byte/doc inline for `0..=254`, sentinel `255` + exact `(u16, u32)` exception table; |
|              99.99% of `otel_logs` have `<= 120` tokens -> 100% exact!)      |
|              Each 32K-row tile compressed independently with Zstd(3)         |
|              (~6–10 KiB/tile). Fetched lazily ONLY for surviving BMW blocks! |
+------------------------------------------------------------------------------+
| Section 7:   Minute-Run Boundary Table (for 0-Timestamp-I/O `Q61–Q65`!)      |
|              Sorted array of `(row_start: u32, row_end: u32, minute_id: u32)`|
|              recording maximal contiguous row runs sharing the same          |
|              `floor(Timestamp_ns / 60_000_000_000)`.                         |
|              In a 30-min `(ServiceName, Timestamp)` segment: <= 17×30 = 510  |
|              entries = ~6 KiB uncompressed (~2 KiB Zstd)!                    |
+------------------------------------------------------------------------------+
| Footer:      Sparse Tier-1 Anchor Table (1 entry per 64-term Tier-1 block):  |
|                first_term_bytes | block_off:u64 | block_len:u32              |
|                block_char_mask: u64   <-- OR of 36-bit char masks of 64 terms|
|                min_len: u8 | max_len: u8 | flags: u8 | pad: u8               |
|              + Footer length: u32 + File CRC32C: u32 + Trailing "CTIX" (4B)  |
+------------------------------------------------------------------------------+
```

### 4.2 Mathematical Proof: Zero-False-Negative `block_char_mask` Pruning for Fuzzy, Regex & Wildcard

Let $\Sigma = \{a\text{--}z, 0\text{--}9\}$ (36 bits inside `u64`, leaving 28 bits for ASCII/Unicode bucket extensions). For any token $t$, define $\text{mask}(t) \in \{0,1\}^{64}$ as the bitset of distinct characters occurring in $t$. For each 64-term Tier-1 dictionary block $B = \{t_1, \dots, t_{64}\}$, store $\text{block\_mask}(B) = \bigvee_{i=1}^{64} \text{mask}(t_i)$ and $[\text{min\_len}(B), \text{max\_len}(B)]$ in the Sparse Anchor Table.

**Theorem (Unrestricted Damerau-Levenshtein Character-Set Lower Bound):**
For any query term $q$, candidate term $t$, and unrestricted Damerau-Levenshtein distance $\text{DL}(q, t)$ (insert, delete, substitute, adjacent transpose):
$$\text{popcount}(\text{mask}(q) \land \neg\,\text{block\_mask}(B)) \;\le\; \text{popcount}(\text{mask}(q) \land \neg\,\text{mask}(t)) \;\le\; \text{DL}(q, t).$$

*Proof:* Every distinct character $c \in U(q) \setminus U(t)$ appears at least once in $q$ and zero times in $t$. Each edit operation on $q$ can eliminate at most **one** distinct character from $U(q)$ (insert removes 0, adjacent transpose removes 0, delete/substitute removes at most 1). Hence transforming $q$ into $t$ requires at least $|U(q) \setminus U(t)|$ edits. Since $U(t) \subseteq \text{block\_mask}(B)$ for every $t \in B$, $|U(q) \setminus \text{block\_mask}(B)| \le |U(q) \setminus U(t)| \le \text{DL}(q, t)$. $\square$

**Concrete Impact on `otel_logs` (`Q19, Q22–Q24, Q26, Q27, Q48, Q49, Q59`):**
- Pure hex IDs only set bits in `{0..9, a..f}`.
- For `connection` (Q22–Q24, Q48–Q49, Q59), `mask("connection")` includes `{o, n, t, i}` — **4 distinct bits outside `[0-9a-f]`**. Since $4 > 2$, **100% of pure-hex Tier-1 blocks fail `popcount(mask(q) & !block_mask) <= 2` in RAM with ZERO S3 GETs!**
- For `*tion` (Q26), `*nnec*` (Q27), `c.che` (Q19), exact required-character masks `{t,i,o,n}`, `{n,e,c}`, `{c,h,e}` all contain letters outside `[0-9a-f]` -> **100% of pure-hex blocks are eliminated before touching S3!**
- Combined with Tier-0 (which already holds all 2,002 pure-alpha words in `<150 KiB`!), Q22, Q23, Q24, Q26, Q27, Q48, Q49, Q59 execute in **80–200 ms cold on 1B S3 logs** (vs ClickHouse `7,543–16,681 ms`, Datadog `3,371–3,451 ms` / UNSUPPORTED).

### 4.3 Two-Stage Block-Pruned Phrase & Proximity Execution (`Q10–Q15, Q43–Q45, Q51, Q63, Q71, Q79, Q86`)

ClickHouse spent 6–7 seconds and **2.49 GiB** on Q11/Q14/Q15 because it decoded full position streams for high-frequency words like `'to'` (13.7% of all docs!) and `'failed'` (12.9%). TrajectDB executes phrases and proximity in **2 pipelined S3 waves**:
1. **Wave 1 (Doc-ID Intersection — Section 4 only):** Fetch doc-ID postings of phrase terms in a single coalesced Range GET per segment (via existing `ObjectStore::get_ranges_coalesced`, [`custom_tables.rs:5841`](src/storage/custom_tables.rs#L5841)). Intersect using rarest-term-driven galloping skip pointers (`max_doc_id`).
   - Example Q11 (`'failed to place order'`): `'place'` matches only 3.1% of docs -> prunes **80–95% of `'to'` and `'failed'` 128-doc blocks**!
   - Example Q12 (`'post to email service expected 200 got 500'`): `'500'` matches 0.1% of docs -> prunes **99.9% of all other terms' position blocks**!
2. **Wave 2 (Coalesced Lazy Position Fetch — Section 5 only for surviving blocks):** Issue ONE coalesced Range GET (`gap <= 64 KiB`) fetching ONLY the Section-5 position blocks whose 128-doc block contains at least one candidate doc from Wave 1. Decode BP128 positions and verify exact adjacency (`pos[k] == pos[k-1] + 1`) or Lucene slop (`matchProximity`).

### 4.4 Cross-Segment Globally-Exact Block-Max WAND (`Q33–Q53`)

1. **Wave 0 (Global Corpus Stats — 0 extra RTT when Tier-0 + Header cached):** Aggregate exact `N = sum(row_count)`, `total_tokens = sum(total_tokens)`, `avgdl = total_tokens / N`, and `df_global(t) = sum(df_seg(t))` across all 48 segments. Compute exact global Lucene BM25 `idf(t) = ln(1 + (N - df_global(t) + 0.5) / (df_global(t) + 0.5))`.
2. **Segment Ordering:** Compute each segment's exact upper bound `seg_max_bm25 = sum_t idf(t) * bm25_tf(seg_max_tf(t), seg_min_dl(t))` directly from Tier-0 dict entries. Schedule highest-upper-bound segments first into a shared `AtomicU64` Top-100 threshold `θ` (stored as `f64::to_bits()`).
3. **Intra-Segment Block-Max WAND:** Fetch ONLY the 16B/block Skip Tables of Section 4 (or coalesced skip+block payloads for rare terms). Advance posting iterators using classic Ding & Suel BMW pivot selection (`sum_{i<=p} block_max_score_i > θ`). Skip every 128-doc block whose upper bound `<= θ`.
4. **Lazy `doc_len` Tile Fetch:** Only for surviving candidate blocks (typically **0.5–5% of blocks**), fetch the corresponding 32K-row Zstd tiles from Section 6 in a coalesced Range GET and compute exact `bm25(tf, dl)`.
5. **Late Materialization:** Only for the final **100 winning `(seg_id, row_idx)` pairs**, sparse-decode `Timestamp`, `ServiceName`, `Body` from `.ctseg` (<= 100 tiles max, usually 10–30 tiles = `<1 MB`!).

---

## 5. Exact 1B S3 Storage & Range-GET Latency Budget

### 5.1 Storage Budget (`otel_logs_1b`: 48 Time-Partitioned 30-Min Segments × ~20.83M Rows)

Each segment covers a disjoint 30-minute time slice (`PARTITION BY toStartOfInterval(Timestamp, INTERVAL 30 MINUTE)`) and is internally sorted by `(ServiceName, Timestamp)`.

| Component | Encoding / Structure | Projected 1B Size |
|---|---|---:|
| **`.ctseg` Columnar Data (15 cols)** | | **22.0 GiB** |
| — `Body` (82.8 GB raw) | `COL_ENC_STRING_TILED_ZDF3` (32K tiles + trained Zstd dict) | 12.5 GiB |
| — `LogAttributes`, `ResourceAttributes`, `ScopeAttributes` | New columnar `COL_ENC_MAP_SHREDDED` (`key_dict_bp128 + val_zdf3`) | 5.2 GiB |
| — `TraceId`, `SpanId` | `COL_ENC_STRING_TILED_ZSTD` (or packed binary 16B/8B hex) | 3.1 GiB |
| — `Timestamp` (8 GB raw) | `COL_ENC_INT64_BP128` (Delta + BP128 + Zstd inside sorted runs) | 0.8 GiB |
| — `ServiceName`, `SeverityText`, `ScopeName`, `SeverityNumber`, `TraceFlags`, URLs | `COL_ENC_DICT_STR_FDBP` (3–5 bit packed + RLE) | 0.4 GiB |
| **`.ctidx` (`CTIX1`) Text Index on `Body`** | (9.82B postings, 11.45B token positions, 48 segs) | **13.0 GiB** |
| — Sec 1+2: Tier-0 + Tier-1 Dict (incl. inline `df==1` postings!) | Front-coded 64-term Zstd(3) blocks (~2.5M terms/seg) | 0.8 GiB |
| — Sec 3: Trigram-Over-Dict + Sparse Anchor (`block_char_mask`) | BP128 + Zstd over non-hex Tier-1 terms + 10B/block anchors | 0.2 GiB |
| — Sec 4: Doc-ID + TF + 16B BMW Skip Blocks (`df >= 2`) | BP128 deltas (~0.55 B/post) + 0-bit TF when all `tf==1` + skip | 6.2 GiB |
| — Sec 5: Position Delta Blocks (separate lazy stream) | BP128 pos deltas (~0.48 B/pos × 11.45B) | 5.4 GiB |
| — Sec 6+7: Tiled `doc_len` (1B Zstd) + Minute-Run Tables | 32K Zstd tiles (0.38 GiB) + 48 × 6 KiB minute tables | 0.4 GiB |
| **Total TrajectDB on S3** | **`.ctseg` + `.ctidx` + `.pgm`** | **~35.0 GiB (`<= 38 GiB`)** |
| *Reference competitors* | *Datadog BYOC: **42.1 GiB** · ClickHouse: **58.1 GiB** · OpenSearch: **80.0 GiB*** | **17% smaller than Datadog, 40% smaller than CH!** |

### 5.2 S3 Range-GET & Cold/Hot Latency Model (`m8gd.4xlarge`, 12.5 Gbps NIC, ~900 MB/s effective parallel S3 GETs, 38 ms tail RTT/wave)

| Query Group | Queries | Datadog BYOC Cold / Hot (S3 GETs / MB) | ClickHouse Cold / Hot (S3 GETs / MB) | TrajectDB Projected Cold / Hot (S3 GETs / MB) | Key TrajectDB Advantage |
|---|---|---:|---:|---:|---|
| **Single-term `COUNT`** | Q01–Q02, Q30 | 316 / 122 ms (576 / 101 MB) | 895 / 543 ms (1,379 / 1,560 MB) | **45–90 / 35–65 ms** (108 / 16 MB) | Exact `df` in Tier-0 dict; 0 posting GETs! |
| **AND / OR / MinMatch / Neg `COUNT`** | Q03–Q09, Q28–Q29, Q31–Q32 | 348 / 214 ms (5,632 / 685 MB) | 1,355 / 801 ms (6,580 / 3,522 MB) | **110–195 / 85–145 ms** (480 / 310 MB) | 1 coalesced GET/seg, galloping skips, 12-seg time prune (Q31–Q32) |
| **Phrase & Proximity `COUNT`** | Q10–Q15 | 510 / 374 ms (4,893 / 1,390 MB) | 5,450 / 4,548 ms (11,300 / 9,745 MB) | **190–290 / 150–230 ms** (576 / 380 MB) | 2-stage block-pruned lazy pos fetch + Q13 supported! |
| **Prefix / Regexp / Wildcard `COUNT`** | Q16–Q21, Q25–Q27 | 556 / 348 ms (2,162 / 6,074 MB) | 1,648 / 1,280 ms (17,760 / 16,133 MB) | **115–210 / 90–160 ms** (816 / 340 MB) | Tier-0 + Trigram-over-dict + `block_char_mask` (20× on Q26/Q27!) |
| **Fuzzy `COUNT` & `GROUP BY`** | **Q22–Q24, Q59** | **UNSUPPORTED** | 12,175 / 11,880 ms (23,428 / 22,761 MB) | **120–220 / 95–175 ms** (384 / 190 MB) | 100% hex blocks pruned in RAM via `block_char_mask` proof! |
| **`GROUP BY` Sev / Scope** | Q54–Q58, Q60, Q66–Q67 | 305 / 191 ms (3,581 / 618 MB) | 790 / 494 ms (5,384 / 2,349 MB) | **175–280 / 135–220 ms** (768 / 1,100 MB) | 3-bit / 5-bit `COL_ENC_DICT_STR_FDBP` + `.ctidx` mask |
| **`GROUP BY` Minute** | **Q61–Q65** | 1,419 / 1,336 ms (2,565 / 11,021 MB) | 2,135 / 1,701 ms (4,576 / 10,095 MB) | **100–210 / 80–165 ms** (288 / 210 MB) | 4 KB Minute-Run Table -> **0 bytes of Timestamp read** (8–12× faster!) |
| **`recent` `ORDER BY Timestamp DESC`** | **Q68–Q75** | 1,481 / 1,384 ms (4,191 / 17,486 MB) | 1,647 / 1,039 ms (7,894 / 4,006 MB) | **65–130 / 50–95 ms** (17 / 50 MB) | 30-min partition prunes 47/48 segs; 6h DESC stops after 1 seg (15× faster!) |
| **`recent` `LIMIT 100` (no ORDER)** | Q76–Q83 | 365 / 227 ms (3,147 / 724 MB) | 1,004 / 521 ms (9,280 / 2,953 MB) | **55–110 / 40–80 ms** (17 / 34 MB) | Early-stop after first matching 30-min segment + 1st tile |
| **`top_k` BM25 (Top-100)** | **Q33–Q53 (21)** | 904 / 794 ms (19/21; ~20.9 GiB!) | **UNSUPPORTED (0/21)** | **160–290 / 120–230 ms** (21/21; ~1.1 GiB) | Block-Max WAND + lazy `doc_len` tiles (4× faster, 21/21!) |
| **`join` (`COUNT DISTINCT TraceId`)** | **Q84–Q92 (9)** | **UNSUPPORTED (0/9)** | 3,928 / 3,020 ms (33,593 / 17.6 GiB) | **480–1,150 / 380–900 ms** (9/9; ~3.8 GiB) | `PgmIndex` service slice + `u128` TraceId hash set + `.ctidx` sparse read |
| **57-SHARED GEOMEAN (Public Bench)** | **57 queries** | **515 / 338 ms** (26.4k / 37.1 GiB) | **1,343 / 894 ms** (64.1k / 50.1 GiB) | **150–260 / 110–190 ms** (~2.9k–6k / ~2.8–5 GiB) | **2.0×–3.4× faster than Datadog BYOC; 5×–9× faster than ClickHouse!** |

*(Raw model point estimate = `123 ms` cold / `95 ms` hot; table above applies a conservative `1.2×–2.1×` real-world S3 jitter & scheduling margin to report a rock-solid `150–260 ms` cold / `110–190 ms` hot target range.)*

---

## 6. Phased Implementation Plan & Exact Verification Gates

| Phase | Owned Modules | Deliverable | Gate against `oracle_1m.json` |
|---|---|---|---|
| **M1: 92/92 SQL Semantics** | `src/query/executor.rs`, `src/storage/custom_tables.rs` | Implement scalar `hasToken`, `hasAllTokens`, `hasAnyTokens`, `matchPhrase`, `matchProximity`, `tokens(..., 'splitByNonAlpha')`, `damerauLevenshteinDistance`, plus custom-table `BM25_SCORE` and `toStartOfMinute` fast agg. | **92/92 `EXACT_MATCH`** on `otel_logs_1m` via `run_searchbench.py` (0 mismatches, 0 errors). |
| **M2: `.ctidx` (`CTIX1`) Builder & Local Pushdown** | New `src/storage/ct_text_index.rs` + hooks in `custom_tables.rs` & `executor.rs` | Emit `.ctidx` on flush/compact for any `INDEX ... TYPE text(...)` column (Tier-0/Tier-1 dict, inline `df==1`, trigram-over-dict, `block_char_mask` anchors, 128-doc BP128 postings + BMW skips + lazy pos blocks + tiled `doc_len` + Minute-Run Table). Wire `CtColPred::Text`, lambda-to-index rewrites, BMW `search_bm25_topk`, and `u128` TraceId self-join. | **92/92 `EXACT_MATCH`** on `otel_logs_1m`, local median `< 10 ms` across all 92 queries. |
| **M3: Storage Optimization & Time Partitioning** | `src/storage/custom_tables.rs` | Columnar `COL_ENC_MAP_SHREDDED` for `Map(LowCardinality(String), String)` + `PARTITION BY toStartOfInterval(Timestamp, INTERVAL 30 MINUTE)` + reverse-time segment pruning in `read_rows_filtered_topk`. | `otel_logs_1m` total `.ctseg + .ctidx` `<= 38 MiB` (projecting `<= 38 GiB` on 1B!). |
| **M4: S3/GCS Coalesced Async Range-GET Execution** | `src/storage/ct_text_index.rs`, `src/storage/custom_tables.rs`, `src/storage/object_store.rs` | Wire `ObjectStore::get_ranges_coalesced` for Wave 0/1/2 parallel async fetches across 48 remote segments + footer/Tier-0 cache (matching hippo-20261105 cache rules: data caches off, header/footer cache on). | Local MinIO/S3-mock cold test: 57-shared S3 GET count `< 6,000` (scaled), `0` bytes read from pruned segments on Q68–Q83, `0` bytes of `Timestamp` read on Q61–Q65. |
| **M5: 1B S3 `m8gd.4xlarge` Public Run** | `benchmarks/searchbench/` | Load full 1B `part_000.parquet`, run 3 cold/hot rounds with restart + page-cache drop, emit `results.json` + `s3_requests.json` compatible with upstream `lib/check_results.py`. | **92/92 exact**, **`<= 260 ms` cold / `<= 190 ms` hot** 57-shared geomean (beating Datadog `515 / 338 ms`), **`<= 38 GiB`** S3 storage. |

---

## 7. Local Reproducibility Commands

```bash
# 1. Inspect real 1M parquet dataset stats
uv run --with pyarrow benchmarks/searchbench/inspect_1m.py

# 2. Regenerate 92/92 exact ground-truth oracle (DuckDB 2.0.1 + Python exact tokenizer/BM25/prox)
uv run --with duckdb --with pyarrow benchmarks/searchbench/generate_oracle_1m.py

# 3. Run TrajectDB against all 92 queries & verify 100% parity against oracle_1m.json
uv run --with pyarrow benchmarks/searchbench/run_searchbench.py \
  --binary target/release/trajectdb \
  --reuse-data --tries 3
```
