# Scalar Functions Reference

TrajectDB validates every SQL function name at query planning time: calling an unrecognized function raises a hard execution error (`unknown SQL function '...'`) rather than silently returning `NULL`. All function names are matched **case-insensitively** (`toStartOfHour` and `TOSTARTOFHOUR` are identical).

---

## String Functions

| Function | Aliases | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| **`lower`** | `lowerUTF8` | `lower(s)` | `Nullable(String)` | Converts `s` to Unicode lowercase. Returns `NULL` if `s` is `NULL`. |
| **`upper`** | `upperUTF8` | `upper(s)` | `Nullable(String)` | Converts `s` to Unicode uppercase. Returns `NULL` if `s` is `NULL`. |
| **`length`** | `len`, `lengthUTF8` | `length(x)` | `Nullable(Int64)` | Unicode scalar character count of string `x`, or element/entry count for arrays and maps. |
| **`substr`** | `substring`, `substringUTF8` | `substr(s, start [, len])` | `Nullable(String)` | Extracts substring starting at **1-based** character position `start` for `len` characters (or to end of string). |
| **`trim`** | `trimBoth` | `trim(s [, chars])` | `Nullable(String)` | Strips leading and trailing Unicode whitespace (or specified `chars`). |
| **`trimLeft`** | — | `trimLeft(s [, chars])` | `Nullable(String)` | Strips leading whitespace (or specified `chars`) from `s`. |
| **`trimRight`** | — | `trimRight(s [, chars])` | `Nullable(String)` | Strips trailing whitespace (or specified `chars`) from `s`. |
| **`replace`** | `replaceAll` | `replace(s, from, to)` | `String` | Replaces **all** occurrences of `from` in `s` with `to`. |
| **`replaceOne`** | — | `replaceOne(s, from, to)` | `String` | Replaces only the **first** occurrence of `from` in `s` with `to`. |
| **`concat`** | — | `concat(a, b, ...)` | `String` | Concatenates all non-`NULL` arguments into a single string (skips `NULL`s; use `a \|\| b` for strict SQL `NULL` propagation). |
| **`split_part`** | — | `split_part(s, delim, idx)` | `String` | Splits `s` on `delim` and returns the **1-based** `idx`-th piece (or `''` if out of bounds). |
| **`splitByChar`** | — | `splitByChar(sep, s [, max_parts])` | `Array(String)` | Splits `s` on the first character of `sep` into a string array (optionally capped at `max_parts`). |
| **`splitByString`** | — | `splitByString(sep, s [, max_parts])` | `Array(String)` | Splits `s` on multi-character delimiter `sep` into a string array. |
| **`contains`** | — | `contains(haystack, needle)` | `Nullable(Bool)` | Case-insensitive substring check. Pushes down into trigram Blooms and `.tidx` FST when `needle` is a literal $\ge 3$ bytes. |
| **`position`** | `positionUTF8` | `position(haystack, needle)` | `Int64` | Case-sensitive **1-based** offset of `needle` in `haystack`, or `0` if not found. |
| **`positionCaseInsensitive`** | `positionCaseInsensitiveUTF8` | `positionCaseInsensitive(haystack, needle)` | `Nullable(Int64)` | Case-insensitive **1-based** offset of `needle` in `haystack`, or `0` if not found. |
| **`multiSearchAny`** | — | `multiSearchAny(haystack, [n1, n2, ...])` | `Int64` | Returns `1` if any needle in the array occurs (case-sensitive) in `haystack`, else `0`. |
| **`multiSearchAnyCaseInsensitive`** | `multiSearchAnyCaseInsensitiveUTF8` | `multiSearchAnyCaseInsensitive(haystack, [n1, ...])` | `Int64` | Case-insensitive Unicode multi-needle check; returns `1` if any needle matches, else `0`. |
| **`countSubstrings`** | — | `countSubstrings(haystack, needle [, start])` | `Int64` | Counts non-overlapping case-sensitive occurrences of `needle` in `haystack` (optional 1-based `start`). |
| **`countSubstringsCaseInsensitive`** | — | `countSubstringsCaseInsensitive(haystack, needle [, start])` | `Int64` | Counts non-overlapping case-insensitive occurrences of `needle` in `haystack`. |
| **`notLike`** | — | `notLike(s, pattern)` | `Nullable(Bool)` | Functional equivalent of `s NOT LIKE pattern` (case-sensitive wildcard negation). |
| **`notILike`** | — | `notILike(s, pattern)` | `Nullable(Bool)` | Functional equivalent of `s NOT ILIKE pattern` (case-insensitive wildcard negation). |
| **`startsWith`** | `starts_with` | `startsWith(s, prefix)` | `Nullable(Bool)` | Case-sensitive prefix check (pushes down into trigram Blooms). |
| **`endsWith`** | `ends_with` | `endsWith(s, suffix)` | `Nullable(Bool)` | Case-sensitive suffix check (pushes down into trigram Blooms). |
| **`empty`** | `isEmpty` | `empty(x)` | `Bool` | Returns `true` for `NULL`, `''`, `[]`, or `{}`; `false` otherwise. |
| **`notEmpty`** | `isNotEmpty` | `notEmpty(x)` | `Bool` | Returns `true` for non-empty strings, arrays, or non-`NULL` scalar values. |

### Pattern Operators (`LIKE` / `ILIKE`)

- `s [NOT] LIKE pattern`: Case-sensitive wildcard matching (`%` matches 0+ characters, `_` matches 1 character). Evaluated via dictionary-once optimization on dictionary-encoded columns.
- `s [NOT] ILIKE pattern`: Case-insensitive wildcard matching; literal substrings $\ge 3$ bytes push down automatically into trigram Blooms and `.tidx` FST.

### Example

```sql
SELECT
    lowerUTF8(model) AS model_norm,
    split_part(model, '-', 1) AS vendor_prefix,
    length(output_text) AS output_chars,
    substr(trim(output_text), 1, 120) AS preview,
    concat(provider, ':', model) AS provider_model
FROM spans
WHERE startsWith(model, 'claude-')
  AND contains(output_text, 'rate limit')
  AND notEmpty(trace_id)
LIMIT 20;
```

---

## Regular Expression Functions & Operators (ReDoS-Proof NFA)

All regular expressions compile to a pure-Rust **Thompson NFA** (`src/query/regex.rs`) with guaranteed $O(N \cdot M)$ linear-time execution — completely immune to catastrophic backtracking (ReDoS). Invalid regex patterns fail fast with a clear query error.

| Function / Operator | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- |
| **`match`** | `match(str, pattern [, flags])` | `Nullable(Bool)` | Returns `true` if `str` matches `pattern`. Pass `'i'` as `flags` for case-insensitive matching. |
| **`regexp_like`** | `regexp_like(str, pattern [, flags])` | `Nullable(Bool)` | ANSI/PostgreSQL alias for `match`. |
| **`~`** / **`REGEXP`** / **`RLIKE`** | `str ~ pattern` | `Nullable(Bool)` | Case-sensitive regex match operator. |
| **`~*`** | `str ~* pattern` | `Nullable(Bool)` | Case-insensitive regex match operator. |
| **`!~`** / **`NOT REGEXP`** | `str !~ pattern` | `Nullable(Bool)` | Negated case-sensitive regex match. |
| **`!~*`** | `str !~* pattern` | `Nullable(Bool)` | Negated case-insensitive regex match. |
| **`extract`** | `extract(str, pattern)` | `String` | Extracts the first capture group (or full match if no capture group) of `pattern` in `str`, or `''` if no match. |
| **`extractAll`** | `extractAll(str, pattern)` | `Array(String)` | Extracts all non-overlapping matches (first capture group or full match) of `pattern` in `str`. |
| **`countMatches`** | `countMatches(str, pattern)` | `Int64` | Counts non-overlapping regex matches of `pattern` in `str`. |

!!! tip "Automatic Index Pushdown for Regex"
    The query planner extracts mandatory literal substrings from the regex AST and pushes them down into `.tseg` trigram Blooms and the `.tidx` FST index so non-matching segments are skipped completely before running the NFA.

```sql
SELECT trace_id, tool_name, status_message
FROM spans
WHERE status = 'ERROR'
  AND (
      match(status_message, 'HTTP 429|rate[_ ]limit', 'i')
      OR tool_name ~ '^stripe_(charge|refund)$'
  )
LIMIT 50;
```

---

## JSON & Shredded Attribute Functions

TrajectDB queries both JSON strings (`output_text`, `tool_args`, `tool_result`), `JSON`/`Dynamic` columns on custom `.ctseg` tables, and 2,048+ typed shredded `attributes` subcolumns (`SA02`/`TB64`) using ClickHouse `JSONExtract*` functions, PostgreSQL `->`/`->>` operators, map subscript syntax, or dot-path navigation.

| Function | Signature | Return Type | Missing / Null Behavior |
| :--- | :--- | :--- | :--- |
| **`JSONHas`** | `JSONHas(doc, path1 [, path2 ...])` | `Bool` | Returns `true` if the nested key/index exists, `false` otherwise. |
| **`JSONExtractString`** | `JSONExtractString(doc, path1 [, ...])` | `Nullable(String)` | Extracts string value (or canonical JSON for nested objects/arrays). Returns `NULL` if missing. |
| **`JSONExtractInt`** | `JSONExtractInt(doc, path1 [, ...])` | `Nullable(Int64)` | Extracts signed 64-bit integer (parses numeric strings and booleans). Returns `NULL` if missing/unparseable. |
| **`JSONExtractUInt`** | `JSONExtractUInt(doc, path1 [, ...])` | `Int64` | Extracts non-negative integer; returns `0` if missing or negative. |
| **`JSONExtractFloat`** | `JSONExtractFloat(doc, path1 [, ...])` | `Nullable(Float64)` | Extracts finite 64-bit float. Returns `NULL` if missing/unparseable. |
| **`JSONExtractBool`** | `JSONExtractBool(doc, path1 [, ...])` | `Bool` | Extracts boolean (`true`, `1`, `'true'`, `'1'` -> `true`). Defaults to `false`. |
| **`JSONExtractRaw`** | `JSONExtractRaw(doc [, path1 ...])` | `String` | Returns raw canonical JSON string of the target value (or `''` if missing). |
| **`JSONExtractArrayRaw`** | `JSONExtractArrayRaw(doc [, path1 ...])` | `Array(String)` | Extracts a JSON array as an array of raw JSON strings (or `[]`). |
| **`JSONLength`** | `JSONLength(doc [, path1 ...])` | `Int64` | Returns the element count of a JSON array or key count of a JSON object (`0` if missing or scalar). |
| **`JSONType`** | `JSONType(doc [, path1 ...])` | `String` | Returns ClickHouse JSON type name (`'String'`, `'Int64'`, `'Double'`, `'Bool'`, `'Array'`, `'Object'`, `'Null'`, or `''`). |
| **`JSONExtract`** | `JSONExtract(doc [, path1 ...], 'Type')` | Target type | Typed JSON extraction supporting ClickHouse type specs (`String`, `Int64`, `Float64`, `Bool`, `Array(...)`, `Nullable(...)`, `Tuple(...)`, `Map(...)`). |
| **`JSONExtractKeysAndValues`** | `JSONExtractKeysAndValues(doc [, path1 ...], 'Type')` | `Array(Tuple(String, T))` | Extracts key-value pairs of a JSON object with values parsed as `'Type'`. |
| **`JSONExtractKeysAndValuesRaw`** | `JSONExtractKeysAndValuesRaw(doc [, path1 ...])` | `Array(Tuple(String, String))` | Extracts key-value pairs of a JSON object with raw JSON string values. |
| **`simpleJSONHas`** | `simpleJSONHas(doc, field)` | `Bool` | Fast top-level key existence check on a JSON object (`false` if missing). |
| **`simpleJSONExtractString`** | `simpleJSONExtractString(doc, field)` | `String` | Fast top-level string extraction (returns `''` if missing). |
| **`simpleJSONExtractRaw`** | `simpleJSONExtractRaw(doc, field)` | `String` | Fast top-level raw JSON value extraction (returns `''` if missing). |
| **`simpleJSONExtractInt`** | `simpleJSONExtractInt(doc, field)` | `Int64` | Fast top-level signed 64-bit integer extraction (returns `0` if missing). |
| **`simpleJSONExtractFloat`** | `simpleJSONExtractFloat(doc, field)` | `Float64` | Fast top-level 64-bit float extraction (returns `0.0` if missing). |
| **`simpleJSONExtractBool`** | `simpleJSONExtractBool(doc, field)` | `Bool` | Fast top-level boolean extraction (returns `false` if missing). |
| **`toJSONString`** | `toJSONString(expr)` | `String` | Serializes any scalar, array, tuple, or map value into a canonical JSON string. |

### Attribute & Path Shorthands

| Syntax | Equivalent Meaning |
| :--- | :--- |
| `attributes->'tenant.region'` / `attributes->>'tenant.region'` | Direct-seek lookup into shredded `SA02` typed subcolumn (or `TB64` overflow tail). |
| `attrs_string['k']`, `attrs_number['k']`, `attrs_bool['k']`, `attributes['k']` | ClickHouse map subscript shorthand normalized to shredded `attributes->'k'`. |
| `col->'nested'->'items'->0` | Chained nested JSON object/array traversal. |
| `payload.items.0.name` | ClickHouse `JSON`/`Dynamic` dot-path navigation with 0-based array indexing on custom tables. |
| `col.path.sub.:Type` | ClickHouse 25.x typed JSON dot-path extraction with explicit target cast (e.g., `attributes_extra.gen_ai.request.model.:String`, `resource_attrs.service.name.:String`). |

```sql
SELECT
    trace_id,
    attributes->'tenant.region' AS region,
    JSONExtractString(output_text, 'decision', 'category') AS category,
    JSONExtractFloat(output_text, 'decision', 'confidence') AS confidence,
    JSONExtractBool(output_text, 'decision', 'escalated') AS escalated,
    JSONExtractUInt(tool_args, 'retry_count') AS retries
FROM spans
WHERE JSONHas(output_text, 'decision')
  AND attributes->'env' = 'production'
LIMIT 25;
```

---

## Map Functions

| Function | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- |
| **`map`** | `map(k1, v1 [, k2, v2 ...])` | `Map` | Constructs a map value from alternating key/value arguments. |
| **`mapContains`** | `mapContains(map_col, key)` | `Bool` | Returns `true` if `key` is present with a non-`NULL` value in `map_col` (works on `attributes`, `attrs_string`, `attrs_number`, `attrs_bool`, and custom `Map(...)` columns). |
| **`mapKeys`** | `mapKeys(map_col)` | `Array(String)` | Returns all keys present in `map_col`. |
| **`mapValues`** | `mapValues(map_col)` | `Array(Dynamic)` | Returns all values present in `map_col`. |
| **`mapFilter`** | `mapFilter((k, v) -> cond, map_col)` | `Map` | Keeps only map entries `(k, v)` for which the lambda predicate `cond` evaluates to truthy. |
| **`length`** / **`lengthUTF8`** | `length(map_col)` | `Int64` | Returns the number of entries in `map_col`. |

```sql
SELECT
    trace_id,
    mapKeys(attributes) AS attr_keys
FROM spans
WHERE mapContains(attributes, 'customer.tier')
LIMIT 10;
```

---

## Math & Histogram Bucketing Functions

| Function | Aliases | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| **`abs`** | — | `abs(x)` | `Int64 \| Float64` | Absolute value of `x`. |
| **`round`** | — | `round(x [, digits])` | `Nullable(Float64)` | Rounds `x` to `digits` decimal places (`0..=10`, default `0`). |
| **`ceil`** | `ceiling` | `ceil(x)` | `Nullable(Float64)` | Smallest integer value $\ge x$. |
| **`floor`** | — | `floor(x)` | `Nullable(Float64)` | Largest integer value $\le x$. |
| **`sqrt`** | — | `sqrt(x)` | `Nullable(Float64)` | Square root (`NULL` if $x < 0$). |
| **`ln`** | — | `ln(x)` | `Nullable(Float64)` | Natural logarithm $\ln(x)$ (`NULL` if $x \le 0$). |
| **`log10`** | — | `log10(x)` | `Nullable(Float64)` | Base-10 logarithm (`NULL` if $x \le 0$). |
| **`pow`** | `power` | `pow(a, b)` | `Nullable(Float64)` | Raises `a` to the power `b` (`NULL` if non-finite). |
| **`greatest`** | — | `greatest(a, b, ...)` | Same as input | Maximum non-`NULL` argument using total ordering. |
| **`least`** | — | `least(a, b, ...)` | Same as input | Minimum non-`NULL` argument using total ordering. |
| **`intDiv`** | — | `intDiv(a, b)` | `Nullable(Int64)` | Integer quotient truncated toward zero (`NULL` on division by zero). |
| **`intDivOrZero`** | — | `intDivOrZero(a, b)` | `Int64` | Integer quotient truncated toward zero, returning `0` when `b = 0`. |
| **`divide`** | — | `divide(a, b)` | `Nullable(Float64)` | Floating-point quotient `a / b`. |
| **`plus`** / **`minus`** / **`multiply`** / **`modulo`** | — | `plus(a, b)`, `minus(a, b)`, `multiply(a, b)`, `modulo(a, b)` | `Int64 \| Float64` | Functional ClickHouse arithmetic operators (`a + b`, `a - b`, `a * b`, `a % b`). |
| **`equals`** / **`notEquals`** | — | `equals(a, b)`, `notEquals(a, b)` | `Nullable(Bool)` | Functional ClickHouse equality/inequality operators (`a = b`, `a != b`). |
| **`isNaN`** | — | `isNaN(x)` | `Bool` | Returns `true` if `x` is IEEE-754 `NaN`, `false` otherwise. |
| **`isFinite`** | — | `isFinite(x)` | `Bool` | Returns `true` if `x` is a finite number (neither `NaN` nor `±Inf`). |
| **`isInfinite`** | — | `isInfinite(x)` | `Bool` | Returns `true` if `x` is `+Inf` or `-Inf`, `false` otherwise. |
| **`ifNotFinite`** | — | `ifNotFinite(x, default)` | `Float64` | Returns `x` if finite, otherwise returns `default`. |
| **`width_bucket`** | `histogram_bucket` | `width_bucket(val, min_val, max_val, buckets)` | `Nullable(Int64)` | Assigns `val` to an equi-width histogram bucket in `1..=buckets` (`0` for underflow $< \text{min}$, `buckets + 1` for overflow $\ge \text{max}$; `buckets` clamped `1..=10000`). Supports vectorized `GROUP BY` over both core columns and shredded attributes! |

```sql
-- Vectorized latency histogram (10 buckets across 0..5000 ms)
SELECT
    width_bucket(duration_ms, 0, 5000, 10) AS bucket,
    COUNT(*) AS span_count,
    ROUND(AVG(cost_usd), 5) AS avg_cost
FROM spans
WHERE kind = 'LLM'
GROUP BY bucket
ORDER BY bucket ASC;
```

---

## Date, Time & Interval Functions

TrajectDB stores core span timestamps (`start_ns`, `end_ns`) as **Unix epoch nanoseconds (`Int64`)**. Timestamp parsing and conversion helpers accept epoch seconds/milliseconds/microseconds/nanoseconds as well as ISO-8601 strings (`YYYY-MM-DD[T| ]HH:MM:SS[.frac][Z|±HH:MM]`).

| Function | Aliases | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| **`now`** | — | `now()` | `Int64` | Current UTC timestamp in Unix epoch nanoseconds. |
| **`now64`** | — | `now64([precision])` | `Int64` | Current UTC timestamp in epoch nanoseconds truncated to `precision` fractional digits (`0..=9`, default `9`). |
| **`INTERVAL`** | — | `INTERVAL <n> <unit>` | `Int64` | Duration in nanoseconds. Units: `nanosecond`/`ns`, `microsecond`/`us`, `millisecond`/`ms`, `second`/`s`, `minute`/`min`, `hour`/`h`, `day`/`d`, `week`/`wk`, `month`, `year`. |
| **`toStartOfInterval`** | — | `toStartOfInterval(ts, INTERVAL n UNIT)` | `Nullable(Int64)` | Floors `ts` to an arbitrary interval boundary (exact UTC calendar math for `month` and `year`). Supported inside incremental Materialized Views. |
| **`toStartOfSecond`** | — | `toStartOfSecond(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to whole second. |
| **`toStartOfMinute`** | — | `toStartOfMinute(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to 1-minute boundary. |
| **`toStartOfFiveMinutes`** | — | `toStartOfFiveMinutes(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to 5-minute boundary. |
| **`toStartOfTenMinutes`** | — | `toStartOfTenMinutes(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to 10-minute boundary. |
| **`toStartOfFifteenMinutes`** | — | `toStartOfFifteenMinutes(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to 15-minute boundary. |
| **`toStartOfHour`** | — | `toStartOfHour(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to 1-hour boundary. |
| **`toStartOfDay`** | `toDate` | `toStartOfDay(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to UTC midnight. |
| **`toStartOfWeek`** | — | `toStartOfWeek(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to start of week. |
| **`toMonday`** | — | `toMonday(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to UTC Monday midnight of its ISO week. |
| **`toLastDayOfWeek`** | — | `toLastDayOfWeek(ts_ns)` | `Nullable(Int64)` | Returns UTC Sunday midnight (`DateTime64(9)` ns) of the ISO week containing `ts_ns`. |
| **`toIntervalSecond`** / **`toIntervalMinute`** / **`toIntervalHour`** / **`toIntervalDay`** | — | `toIntervalMinute(n)` | `Nullable(Int64)` | Converts scalar count `n` into a nanosecond duration interval (`n * unit_ns`). |
| **`toStartOfMonth`** | — | `toStartOfMonth(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to UTC 1st day of the month (`00:00:00`). |
| **`toRelativeDayNum`** | — | `toRelativeDayNum(ts_ns)` | `Nullable(Int64)` | Number of days since the Unix epoch (`1970-01-01`). |
| **`toYYYYMM`** | — | `toYYYYMM(ts_ns)` | `Nullable(Int64)` | Encodes UTC year and month as `YYYYMM` integer (e.g., `202612`). |
| **`toYYYYMMDD`** | — | `toYYYYMMDD(ts_ns)` | `Nullable(Int64)` | Encodes UTC date as `YYYYMMDD` integer (e.g., `20261202`). |
| **`today`** / **`yesterday`** | — | `today()`, `yesterday()` | `Int64` | UTC midnight epoch ns for today / yesterday. |
| **`addDays`** / **`subtractDays`** | — | `addDays(ts, n)`, `subtractDays(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` days from `ts`. |
| **`addWeeks`** / **`subtractWeeks`** | — | `addWeeks(ts, n)`, `subtractWeeks(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` weeks from `ts`. |
| **`addHours`** / **`subtractHours`** | — | `addHours(ts, n)`, `subtractHours(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` hours from `ts`. |
| **`addMinutes`** / **`subtractMinutes`** | — | `addMinutes(ts, n)`, `subtractMinutes(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` minutes from `ts`. |
| **`addSeconds`** / **`subtractSeconds`** | — | `addSeconds(ts, n)`, `subtractSeconds(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` seconds from `ts`. |
| **`addMilliseconds`** / **`subtractMilliseconds`** | — | `addMilliseconds(ts, n)`, `subtractMilliseconds(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` milliseconds from `ts`. |
| **`addMicroseconds`** / **`subtractMicroseconds`** | — | `addMicroseconds(ts, n)`, `subtractMicroseconds(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` microseconds from `ts`. |
| **`date_trunc`** | — | `date_trunc(unit, ts_ns)` | `Nullable(Int64)` | PostgreSQL-style truncation. Units: `'second'`, `'minute'`, `'5minute'`, `'15minute'`, `'hour'`, `'day'`, `'week'`, `'month'`. |
| **`time_bucket`** | — | `time_bucket(bucket_ms, ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to arbitrary millisecond bucket width (`bucket_ms >= 1`). |
| **`dateDiff`** | `date_diff` | `dateDiff(unit, start, end)` | `Nullable(Int64)` | Signed elapsed units `(end - start) / unit_ns`. Units: `ns`, `us`, `ms`, `second`, `minute`, `hour`, `day`, `week`. |
| **`formatDateTime`** | — | `formatDateTime(ts, fmt)` | `Nullable(String)` | Formats UTC timestamp `ts` using strftime/ClickHouse format tokens (`%Y`, `%m`, `%d`, `%H`, `%M`, `%S`, `%F`, `%T`, etc.). |
| **`toDateTime`** | — | `toDateTime(x)` | `Nullable(Int64)` | Parses epoch number or ISO-8601 string and truncates to second precision (returned as epoch ns). |
| **`toDateTime64`** | — | `toDateTime64(x [, prec])` | `Nullable(Int64)` | Auto-normalizes s/ms/µs/ns or ISO-8601 string to epoch ns truncated to `prec` (`0..=9`). |
| **`parseDateTimeBestEffort`** | `parseDateTimeBestEffortOrNull` | `parseDateTimeBestEffort(str)` | `Nullable(Int64)` | Best-effort ISO-8601 / epoch parser (second precision); returns `NULL` on unparseable inputs. |
| **`parseDateTime64BestEffort`** | `parseDateTime64BestEffortOrNull` | `parseDateTime64BestEffort(str [, prec])` | `Nullable(Int64)` | Best-effort ISO-8601 / epoch parser with sub-second precision; returns `NULL` on unparseable inputs. |
| **`fromUnixTimestamp`** | — | `fromUnixTimestamp(sec)` | `Nullable(Int64)` | Converts Unix epoch **seconds** to TrajectDB epoch nanoseconds. |
| **`fromUnixTimestamp64Milli`** | — | `fromUnixTimestamp64Milli(ms)` | `Nullable(Int64)` | Converts Unix epoch **milliseconds** to TrajectDB epoch nanoseconds. |
| **`fromUnixTimestamp64Micro`** | — | `fromUnixTimestamp64Micro(us)` | `Nullable(Int64)` | Converts Unix epoch **microseconds** to TrajectDB epoch nanoseconds. |
| **`fromUnixTimestamp64Nano`** | — | `fromUnixTimestamp64Nano(ns)` | `Nullable(Int64)` | Converts Unix epoch **nanoseconds** to TrajectDB epoch nanoseconds. |
| **`toUnixTimestamp`** | — | `toUnixTimestamp(ts)` | `Nullable(Int64)` | Converts timestamp to Unix epoch **seconds**. |
| **`toUnixTimestamp64Milli`** | — | `toUnixTimestamp64Milli(ts)` | `Nullable(Int64)` | Converts timestamp to Unix epoch **milliseconds**. |
| **`toUnixTimestamp64Micro`** | — | `toUnixTimestamp64Micro(ts)` | `Nullable(Int64)` | Converts timestamp to Unix epoch **microseconds**. |
| **`toUnixTimestamp64Nano`** | — | `toUnixTimestamp64Nano(ts)` | `Nullable(Int64)` | Converts timestamp to Unix epoch **nanoseconds**. |

```sql
SELECT
    toStartOfInterval(start_ns, INTERVAL 15 MINUTE) AS bucket_ns,
    COUNT(*) AS calls,
    AVG(dateDiff('millisecond', start_ns, end_ns)) AS avg_elapsed_ms
FROM spans
WHERE start_ns >= now() - INTERVAL 24 HOUR
  AND parseDateTime64BestEffortOrNull(attributes->'client_ts') IS NOT NULL
GROUP BY bucket_ns
ORDER BY bucket_ns DESC;
```

---

## Type Cast & Safe Conversion Functions

| Function | Signature | Return Type | Unparseable Input Behavior |
| :--- | :--- | :--- | :--- |
| **`CAST`** / **`::`** | `CAST(expr AS <type>)`, `CAST(expr, 'Type')`, `expr::Type` | Target type | Supports ANSI SQL and ClickHouse types including `Nullable(...)`, `LowCardinality(...)`, `Array(...)`, `UUID`, `Decimal*`, `DateTime*`, `Int*`, `UInt*`, `Float*`, `Bool`, and `String`. |
| **`toString`** / **`toUUID`** | `toString(x)`, `toUUID(x)` | `Nullable(String)` | Formats any non-`NULL` value to string. |
| **`toUUIDOrNull`** / **`toUUIDOrZero`** | `toUUIDOrNull(x)`, `toUUIDOrZero(x)` | `Nullable(String)` / `String` | Validates UUID format; returns `NULL` or nil UUID (`00000000-0000-0000-0000-000000000000`) on invalid input. |
| **`toInt8`** / **`toInt16`** / **`toInt32`** / **`toInt64`** | `toInt64(x)` | `Nullable(Int64)` | Truncates floats, parses integer/float strings; returns `NULL` on invalid string. |
| **`toInt32OrZero`** / **`toInt64OrZero`** | `toInt64OrZero(x)` | `Int64` | Returns `0` on `NULL` or unparseable string (never `NULL`). |
| **`toInt32OrNull`** / **`toInt64OrNull`** | `toInt64OrNull(x)` | `Nullable(Int64)` | Returns `NULL` on unparseable string. |
| **`toUInt8`** / **`toUInt16`** / **`toUInt32`** / **`toUInt64`** | `toUInt32(x)` | `Nullable(Int64)` | Clamps to target unsigned range (`0..=255`, `0..=65535`, `0..=4294967295`, `>= 0`). |
| **`toUInt32OrZero`** / **`toUInt64OrZero`** | `toUInt64OrZero(x)` | `Int64` | Returns `0` on `NULL`, negative, or unparseable input. |
| **`toFloat32`** / **`toFloat64`** | `toFloat64(x)` | `Nullable(Float64)` | Parses finite floats; returns `NULL` on invalid input. |
| **`toFloat64OrZero`** | `toFloat64OrZero(x)` | `Float64` | Returns `0.0` on `NULL` or unparseable string. |
| **`toFloat64OrNull`** | `toFloat64OrNull(x)` | `Nullable(Float64)` | Returns `NULL` on unparseable string. |
| **`toDecimal32`** / **`toDecimal64`** / **`toDecimal128`** | `toDecimal64(x, scale)` | `Nullable(Float64)` | Parses and rounds `x` to `scale` decimal digits. |
| **`accurateCastOrNull`** | `accurateCastOrNull(x, 'Type')` | `Nullable(T)` | Strict typed conversion returning `NULL` on overflow, non-numeric text, or format mismatch. |
| **`hex`** / **`octet_length`** | `hex(x)`, `octet_length(s)` | `String` / `Int64` | Uppercase hexadecimal representation of integer/bytes, and UTF-8 byte length of string. |
| **`JSONExtractKeys`** / **`mapFromArrays`** | `JSONExtractKeys(doc [, path...])`, `mapFromArrays(keys, vals)` | `Array(String)` / `Map` | Extracts sorted JSON object keys at root or nested path; constructs an object/map by zipping parallel key and value arrays. |
| **`toNullable`** | `toNullable(x)` | `Nullable(T)` | Wraps value type as nullable (ClickHouse compatibility pass-through). |
| **`assumeNotNull`** | `assumeNotNull(x)` | `T` | Strips `Nullable(...)` wrapper (ClickHouse compatibility pass-through). |
| **`identity`** | `identity(x)` | Same as input | Returns `x` unchanged. |

```sql
SELECT
    trace_id,
    toInt64OrZero(attributes->'http.status_code') AS status_code,
    toFloat64OrZero(JSONExtractRaw(output_text, 'confidence')) AS conf,
    CAST(input_tokens AS FLOAT64) / GREATEST(CAST(output_tokens AS FLOAT64), 1.0) AS io_ratio
FROM spans
LIMIT 20;
```

---

## Conditional & Null-Handling Functions

| Function | Aliases | Signature | Description |
| :--- | :--- | :--- | :--- |
| **`if`** | — | `if(cond, then_val, else_val)` | ClickHouse ternary conditional; evaluates `then_val` when `cond` is `TRUE`, else `else_val`. |
| **`multiIf`** | — | `multiIf(c1, v1, c2, v2, ..., else_val)` | Multi-branch conditional (requires odd number of arguments $\ge 3$); lowers to `CASE WHEN`. |
| **`CASE`** | — | `CASE WHEN c1 THEN v1 ... [ELSE e] END` | Standard ANSI conditional expression. |
| **`coalesce`** | `ifNull` | `coalesce(a, b, ...)` | Returns the first non-`NULL` argument, or `NULL` if all arguments are `NULL`. |
| **`nullIf`** | — | `nullIf(a, b)` | Returns `NULL` if `a = b`, otherwise returns `a`. |
| **`isNull`** | — | `isNull(x)` | Returns `true` if `x` is `NULL`, `false` otherwise. |
| **`isNotNull`** | — | `isNotNull(x)` | Returns `true` if `x` is not `NULL`, `false` otherwise. |

```sql
SELECT
    trace_id,
    multiIf(
        duration_ms < 500, 'fast',
        duration_ms < 2000, 'normal',
        'slow'
    ) AS latency_tier,
    coalesce(tool_name, model, 'unknown') AS target,
    if(status = 'ERROR', 1, 0) AS is_err
FROM spans
LIMIT 25;
```

---

## Hashing & UUID Functions

| Function | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- |
| **`cityHash64`** | `cityHash64(arg1 [, arg2 ...])` | `Int64` | Deterministic 63-bit non-negative hash (backed by BLAKE3 with length-prefixed framing) over 1 or more arguments. Ideal for deterministic A/B bucketing and traffic sampling (`cityHash64(user_id) % 100 < 10`). |
| **`sipHash64`** | `sipHash64(arg1 [, arg2 ...])` | `Int64` | Deterministic pure-Rust **SipHash-2-4** hash over 1 or more arguments (ClickHouse-compatible bucketing/sampling hash). |
| **`generateUUIDv4`** | `generateUUIDv4()` | `String` | Generates a random RFC 4122 UUIDv4 string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`). |

```sql
SELECT
    cityHash64(trace_id) % 10 AS shard_bucket,
    COUNT(*) AS spans
FROM spans
GROUP BY shard_bucket
ORDER BY shard_bucket;
```

---

## Array, Tuple & Higher-Order Lambda Functions

Higher-order array functions accept ClickHouse lambda expressions with either a single parameter (`x -> expr`) or multiple parameters (`(x, y) -> expr`) zipped across multiple arrays. Arbitrary expressions also support postfix **1-based tuple access** (`expr.1`, `expr.2`) and **expression subscripting** (`arr[idx]`, `arrayMap(...)[1]`).

| Function | Aliases | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| **`array`** | `[a, b, ...]` | `array(e1, e2, ...)` | `Array` | Constructs an array value. |
| **`tuple`** | `(a, b, ...)` | `tuple(e1, e2, ...)` | `Tuple` | Constructs a tuple value (used for composite dictionary keys, keyset comparisons, etc.). |
| **`tupleElement`** | `t.1`, `t.2` | `tupleElement(t, idx [, default])` | Element type | Extracts the **1-based** element `idx` (or named field) from tuple `t`, returning `default` if out of bounds. |
| **`tupleConcat`** | — | `tupleConcat(t1, t2, ...)` | `Tuple` | Concatenates two or more tuples into a single flat tuple. |
| **`arrayElement`** | `arr[idx]` | `arrayElement(arr, idx)` | Element type | Extracts **1-based** element `idx` (supports negative reverse indexing) from `arr`. |
| **`arrayConcat`** | — | `arrayConcat(a1, a2, ...)` | `Array` | Concatenates multiple arrays into one array. |
| **`arrayDistinct`** | — | `arrayDistinct(arr)` | `Array` | Removes duplicate elements while preserving first-seen order. |
| **`arrayCompact`** | — | `arrayCompact(arr)` | `Array` | Collapses consecutive duplicate elements. |
| **`arrayFlatten`** | — | `arrayFlatten(arr)` | `Array` | Flattens nested arrays recursively into a single 1D array. |
| **`arraySlice`** | — | `arraySlice(arr, offset [, len])` | `Array` | Extracts a sub-array starting at 1-based `offset` (negative offsets count from end) for `len` elements. |
| **`arrayPushBack`** | — | `arrayPushBack(arr, val)` | `Array` | Appends `val` to the end of `arr`. |
| **`arrayPushFront`** | — | `arrayPushFront(arr, val)` | `Array` | Prepends `val` to the start of `arr`. |
| **`arrayZip`** | — | `arrayZip(a1, a2, ...)` | `Array(Tuple)` | Combines equal-length arrays element-by-element into an array of tuples. |
| **`arrayEnumerate`** | — | `arrayEnumerate(arr)` | `Array(Int64)` | Returns `[1, 2, ..., length(arr)]`. |
| **`range`** | — | `range([start,] end [, step])` | `Array(Int64)` | Generates integer sequence `[start, start + step, ...)` strictly less than `end`. |
| **`indexOf`** | `indexOfAssumeSorted` | `indexOf(arr, val)` | `Int64` | Returns **1-based** index of first occurrence of `val` in `arr`, or `0` if not found. |
| **`countEqual`** | — | `countEqual(arr, val)` | `Int64` | Counts occurrences of `val` inside `arr`. |
| **`arrayStringConcat`** | — | `arrayStringConcat(arr [, sep])` | `String` | Joins stringified elements of `arr` with `sep` (default `''`). |
| **`arraySum`** | — | `arraySum([x -> expr,] arr)` | `Float64` | Sum of numeric elements (or lambda-mapped values) in `arr`. |
| **`arrayMin`** | — | `arrayMin([x -> expr,] arr)` | Element type | Minimum element (or lambda-mapped value) in `arr`. |
| **`arrayMax`** | — | `arrayMax([x -> expr,] arr)` | Element type | Maximum element (or lambda-mapped value) in `arr`. |
| **`arrayAvg`** | — | `arrayAvg([x -> expr,] arr)` | `Float64` | Arithmetic mean of numeric elements (or lambda-mapped values) in `arr`. |
| **`arraySort`** | — | `arraySort([x -> key,] arr)` | `Array` | Sorts `arr` in ascending order (optionally by lambda sort key). |
| **`arrayReverseSort`** | — | `arrayReverseSort([x -> key,] arr)` | `Array` | Sorts `arr` in descending order (optionally by lambda sort key). |
| **`arrayJoin`** | — | `arrayJoin(arr)` | Element type | Expands one row per element when used in `SELECT` (including post-aggregate `arrayJoin(groupArray(...))`; or prefer `[LEFT] ARRAY JOIN` in `FROM`). |
| **`arrayMap`** | — | `arrayMap(x -> expr, arr [, arr2 ...])` | `Array` | Applies lambda to each element (or zipped tuple of elements) and returns mapped array. |
| **`arrayFilter`** | — | `arrayFilter(x -> cond, arr)` | `Array` | Keeps elements for which `cond` evaluates to truthy. |
| **`arraySplit`** | — | `arraySplit((x, ...) -> cond, arr)` | `Array(Array)` | Splits `arr` into sub-arrays wherever `cond` evaluates to truthy. |
| **`arrayFold`** | — | `arrayFold((acc, x) -> expr, arr, init)` | Accumulator type | Left-folds `arr` starting from `init` using lambda `(acc, x) -> expr`. |
| **`arrayExists`** | — | `arrayExists(x -> cond, arr)` | `Bool` | Returns `true` if any element satisfies `cond`. |
| **`arrayAll`** | — | `arrayAll(x -> cond, arr)` | `Bool` | Returns `true` if every element satisfies `cond` (`true` for empty arrays). |
| **`arrayFirst`** | — | `arrayFirst(x -> cond, arr)` | Element or `NULL` | Returns the first element satisfying `cond`, or `NULL` if none match. |
| **`arrayFirstIndex`** | — | `arrayFirstIndex(x -> cond, arr)` | `Int64` | Returns **1-based** index of the first element satisfying `cond`, or `0` if none match. |
| **`arrayLast`** | — | `arrayLast(x -> cond, arr)` | Element or `NULL` | Returns the last element satisfying `cond`, or `NULL` if none match. |
| **`arrayLastIndex`** | — | `arrayLastIndex(x -> cond, arr)` | `Int64` | Returns **1-based** index of the last element satisfying `cond`, or `0` if none match. |
| **`arrayCount`** | — | `arrayCount(x -> cond, arr)` | `Int64` | Counts elements satisfying `cond`. |
| **`length`** / **`lengthUTF8`** | `len` | `length(arr)` | `Int64` | Returns the number of elements in `arr`. |
| **`has`** | `array_contains` | `has(arr, elem)` | `Bool` | Case-insensitive membership test for `elem` inside `arr`. |
| **`hasAny`** | `has_any` | `hasAny(arr, e1 [, e2 ...])` | `Bool` | Returns `true` if `arr` contains any of the specified elements. |
| **`hasAll`** | `has_all` | `hasAll(arr, e1 [, e2 ...])` | `Bool` | Returns `true` if `arr` contains all specified elements. |

```sql
SELECT
    trace_id,
    arrayMap(t -> lower(trim(t)), splitByChar(',', attributes->'tags_csv')) AS clean_tags,
    arrayCount(t -> startsWith(t, 'err:'), splitByChar(',', attributes->'tags_csv')) AS err_tag_count
FROM spans
WHERE arrayExists(t -> t = 'prod', splitByChar(',', attributes->'tags_csv'))
LIMIT 20;
```

---

## Dictionary Lookup Functions

Perform $O(1)$ in-memory enrichment against dictionaries created via [`CREATE DICTIONARY`](statements-ddl.md#dictionaries-create-reload-drop-show). All dictionary functions enforce tenant RLS and owner access checks. For `COMPLEX_KEY_HASHED()` dictionaries, pass a tuple as `key` (e.g., `tuple(org_id, model)`).

| Function | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- |
| **`dictHas`** | `dictHas(dict, key)` | `Int64` | Returns `1` if `key` exists in `dict`, `0` otherwise. |
| **`dictGet`** | `dictGet(dict, attr, key)` | Dynamic | Returns attribute value, falling back to the dictionary column's declared `DEFAULT`. |
| **`dictGetOrNull`** | `dictGetOrNull(dict, attr, key)` | `Nullable(Dynamic)` | Returns attribute value if `key` is present in `dict`, or `NULL` if missing. |
| **`dictGetOrDefault`** | `dictGetOrDefault(dict, attr, key, default)` | Dynamic | Returns attribute value, falling back to `default` if missing. |
| **`dictGetString`** / **`dictGetStringOrDefault`** | `dictGetString(dict, attr, key)` | `String` | String-coerced lookup (default `''` if missing). |
| **`dictGetInt64`** / **`dictGetInt64OrDefault`** / **`dictGetInt32`** | `dictGetInt64(dict, attr, key)` | `Int64` | Signed integer lookup (default `0` if missing). |
| **`dictGetUInt64`** / **`dictGetUInt64OrDefault`** / **`dictGetUInt32`** / **`dictGetUInt8`** | `dictGetUInt64(dict, attr, key)` | `Int64` | Unsigned integer lookup (default `0` if missing). |
| **`dictGetFloat64`** / **`dictGetFloat64OrDefault`** / **`dictGetFloat32`** | `dictGetFloat64(dict, attr, key)` | `Float64` | Floating-point lookup (default `0.0` if missing). |
| **`dictGetUUID`** | `dictGetUUID(dict, attr, key)` | `String` | UUID string lookup. |
| **`dictGetDateTime`** | `dictGetDateTime(dict, attr, key)` | `Int64` | Epoch timestamp lookup. |

```sql
SELECT
    model,
    dictGetStringOrDefault('model_pricing', 'tier', model, 'unlisted') AS tier,
    SUM(input_tokens / 1000000.0 * dictGetFloat64OrDefault('model_pricing', 'input_per_1m', model, 0.0)) AS est_input_usd
FROM spans
WHERE dictHas('model_pricing', model) = 1
GROUP BY model, tier;
```

---

## Full-Text Search, Vector Distance & Introspection Functions

| Function | Aliases | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| **`SEARCH_TEXT`** | `TEXT_SEARCH` | `SEARCH_TEXT(needle)` | `Bool` | Full-row case-insensitive search across prompts, completions, tool args/results, status messages, and attributes. Supports exact quoted phrase syntax (`SEARCH_TEXT('"rate limit exceeded"')`). Pushes down into the `.tidx` Unicode case-folded FST inverted index, skipping zero-hit segments with zero `.tseg`/Merkle reads. |
| **`BM25_SCORE`** | `BM25` | `BM25_SCORE([col,] query [, k1, b])` | `Float64` | Elasticsearch-class Okapi BM25 relevance scoring (`k1=1.2`, `b=0.75` defaults) with per-field phrase boost for ranking top-K search results (`ORDER BY BM25_SCORE(output_text, 'timeout retry') DESC`). |
| **`PHRASE_SEARCH`** | — | `PHRASE_SEARCH(col, phrase)` | `Bool` | Exact contiguous Unicode token-sequence phrase matching (handles `camelCase`, `snake_case`, and Unicode case folding; pushes down into `.tidx` on direct span columns). |
| **`FUZZY_SEARCH`** | — | `FUZZY_SEARCH(col, query [, max_edit_dist])` | `Bool` | Typo-tolerant Damerau-Levenshtein fuzzy search (`max_edit_dist` default `1` or auto `1..=2` by token length, using Unicode char distance). |
| **`ANY_ATTR_CONTAINS`** | `SEARCH_ALL_ATTRS` | `ANY_ATTR_CONTAINS(needle)` | `Bool` | Case-insensitive substring search across all keys/values inside `attributes`, pruned by `attr_trigram_bloom` and `.tidx`. |
| **`cosineDistance`** | — | `cosineDistance(vec_a, vec_b)` | `Nullable(Float64)` | Computes $1 - \frac{a \cdot b}{\|a\|\|b\|}$ in `[0.0, 2.0]` over two equal-length float vectors (`NULL` on mismatch or zero norm). |
| **`indexHint`** | — | `indexHint(expr)` | `Bool` | ClickHouse compatibility hint wrapper; evaluates to `true`. |
| **`version`** | — | `version()` | `String` | Returns the TrajectDB engine version string. |
| **`current_database`** | `currentDatabase` | `current_database()` | `String` | Returns the active database name (`'default'`). |
| **`current_schema`** | — | `current_schema()` | `String` | Returns the active schema name (`'public'`). |
| **`hostName`** | — | `hostName()` | `String` | Returns the current node hostname string (ClickHouse compatibility). |

```sql
-- FST-accelerated full-text search across every span field
SELECT trace_id, span_id, model, tool_name, duration_ms
FROM spans
WHERE project_id = 'acme_prod'
  AND SEARCH_TEXT('insufficient_quota')
ORDER BY start_ns DESC
LIMIT 20;
```

---

## See Also

- [Aggregate & Window Functions Reference](functions-aggregate.md)
- [SELECT Queries & Clauses](statements-select.md)
- [ATQL & AI Trajectory Queries](atql-and-ai-queries.md)
- [Search & Indexing Architecture](../SEARCH_AND_INDEXING.md)
