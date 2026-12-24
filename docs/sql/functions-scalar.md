# Scalar Functions Reference

TrajectDB validates every SQL function name at query planning time: calling an unrecognized function raises a hard execution error (`unknown SQL function '...'`) rather than silently returning `NULL`. All function names are matched **case-insensitively** (`toStartOfHour` and `TOSTARTOFHOUR` are identical). See the [generated validator index](function-index.md) and [porting guide](../reference/sql-differences.md) for aliases and behavior that differs from other systems.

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
| **`hasToken`** | — | `hasToken(haystack, token)` | `UInt8` | Case-sensitive exact-byte token check matching ClickHouse (`ASCII` alphanumeric and non-ASCII UTF-8 bytes are token bytes; ASCII non-alphanumeric bytes are separators). Uses `.ctidx` as a candidate pre-filter and rechecks exact case on candidate tiles; inside replicated entries below apply level 2 it keeps legacy case-folded `Bool` semantics. |
| **`hasTokenCaseInsensitive`** | — | `hasTokenCaseInsensitive(haystack, token)` | `UInt8` | ASCII case-insensitive byte-tokenized check matching ClickHouse (ASCII letters fold case; non-ASCII bytes are compared verbatim; ASCII non-alphanumeric bytes are separators). Uses `.ctidx` as a candidate pre-filter with residual recheck. |
| **`hasAllTokens`** | — | `hasAllTokens(haystack, tokens)` | `Bool` | Case-sensitive exact-byte multi-token check returning `true` when every token in `tokens` (array or token string) appears in `haystack`. Uses `.ctidx` as a candidate pre-filter with residual recheck; below apply level 3 it keeps legacy case-folded semantics. |
| **`hasAllTokensCaseInsensitive`** | — | `hasAllTokensCaseInsensitive(haystack, tokens)` | `Bool` | ASCII case-insensitive multi-token check matching `hasTokenCaseInsensitive` for every token in `tokens`. Uses `.ctidx` as a candidate pre-filter with residual recheck. |
| **`hasAnyTokens`** | — | `hasAnyTokens(haystack, tokens)` | `Bool` | Case-sensitive exact-byte multi-token check returning `true` when any token in `tokens` appears in `haystack`. Uses `.ctidx` as a candidate pre-filter with residual recheck; below apply level 3 it keeps legacy case-folded semantics. |
| **`hasAnyTokensCaseInsensitive`** | — | `hasAnyTokensCaseInsensitive(haystack, tokens)` | `Bool` | ASCII case-insensitive multi-token check matching `hasTokenCaseInsensitive` for any token in `tokens`. Uses `.ctidx` as a candidate pre-filter with residual recheck. |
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

- `s [NOT] LIKE pattern [ESCAPE 'c']`: Case-sensitive wildcard matching (`%` matches 0+ characters, `_` matches 1 character). Evaluated via dictionary-once optimization on dictionary-encoded columns.
- `s [NOT] ILIKE pattern [ESCAPE 'c']`: Case-insensitive wildcard matching; literal substrings $\ge 3$ bytes push down automatically into trigram Blooms and `.tidx` FST.

Standard SQL endpoints, including PGwire, treat a backslash literally (`\`), whereas the ClickHouse dialect uses backslash as the LIKE escape after decoding the string literal. A cluster coordinator applies the same dialect rule to the outer query of `SELECT ... FROM (subquery)`.

Add `ESCAPE '<c>'` after the pattern to choose an escape character. The escape makes the next character literal: `s LIKE '100#%' ESCAPE '#'` matches only the literal `100%`, `s LIKE 'a#_b' ESCAPE '#'` matches `a_b` but not `axb`, and `##` matches one `#`. `NOT LIKE`, `ILIKE` and `NOT ILIKE` accept the same clause. The escape is found before `ILIKE` ignores letter case, so `ILIKE 'AX_B' ESCAPE 'X'` matches `a_b`. The escape string must be empty (no escape character) or a single character; a longer string is an error. An explicit escape applies in either dialect, including on a cluster coordinator. PGwire catalog queries (for example `pg_catalog.pg_class` filters) accept the same `ESCAPE` clause, but there a longer escape string matches no rows instead of raising an error.

On the edge engine the only pattern predicate is `column LIKE 'pattern'` in `WHERE`, and that `LIKE` already ignores ASCII letter case and treats a backslash literally. It has no `ILIKE` or `NOT LIKE`, which fail to parse with `expected comparison operator in WHERE`, and no `ESCAPE` clause.

<!-- test -->
```sql
SELECT 'trajectdb' LIKE 'traject%', 'a_b' ILIKE 'A_B';
```

<!-- test -->
```sql
SELECT '100%' LIKE '100#%' ESCAPE '#', 'a_b' ILIKE 'A#_B' ESCAPE '#';
```

### Example

<!-- test -->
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

All regular expressions compile to a pure-Rust **Thompson NFA** (`src/query/regex.rs`) with guaranteed $O(N \cdot M)$ linear-time execution — completely immune to catastrophic backtracking (ReDoS). Invalid regex patterns fail fast with a clear query error: invalid or unsupported patterns fail closed with `InvalidArgument` across scalar, aggregate/`HAVING`, `arrayExists(..., tokens(...))`, and `DELETE`/`UPDATE` `WHERE` evaluation (rather than silently degrading to `NULL`, `false`, `''`, or unchanged text).

**Supported regex subset:** literals, `.`, `^`, `$`, `\A`, `\z`, `|`, `(...)`, `(?:...)`, quantifiers (`*`, `+`, `?`, `{m}`, `{m,}`, `{m,n}`), character classes (`[...]`, `[^...]`, ranges `a-z`), character-class shorthands outside `[...]` (`\d`, `\D`, `\w`, `\W`, `\s`, `\S`), whitespace/hex escapes (`\n`, `\t`, `\r`, `\xHH`, `\x{...}`), and escaped punctuation (e.g. `\.`, `\\`, `\(`, `\$`). **Unsupported escapes** — including word boundaries (`\b`, `\B`), Unicode property classes (`\p{...}`, `\P{...}`), backreferences (`\1`–`\9`), and alphanumeric escapes inside `[...]` other than `\n`/`\t`/`\r`/`\xHH`/`\x{...}` (such as `[\d]`) — are **rejected with an `InvalidArgument` error** rather than matching literal characters.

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
| **`regexp_replace`** / **`replaceRegexpAll`** | `regexp_replace(str, pattern, repl [, flags])` | `String` | Replaces regex matches (`regexp_replace` replaces first unless `'g'` flag; `replaceRegexpAll` replaces all). |

`extractAll` and `countMatches` skip an empty match that starts where the previous match ended, as the Rust `regex` crate's `captures_iter` does. Other empty matches still count. For example, `extractAll('aaa-b', '(a*)')` returns `['aaa', '', '']` and `countMatches('aaa-b', '(a*)')` returns `3`. A statement applied from a replicated log keeps the earlier behaviour, which also counts that empty match, so an entry committed by an earlier build stores the same value on every replica.

!!! tip "Automatic Index Pushdown for Regex"
    The query planner extracts mandatory literal substrings from the regex AST and pushes them down into `.tseg` trigram Blooms and the `.tidx` FST index so non-matching segments are skipped completely before running the NFA.

<!-- test -->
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
| `attrs_string['k']`, `attrs_number['k']`, `attrs_bool['k']`, `attributes['k']` | ClickHouse map subscript shorthand normalized to shredded `attributes->'k'` on built-in spans and traces. A missing key returns `NULL`. The reported value type is `Nullable(String)`. |
| `col->'nested'->'items'->0` | Chained nested JSON object/array traversal. |
| `payload.items.0.name` | ClickHouse `JSON`/`Dynamic` dot-path navigation with 0-based array indexing on custom tables. |
| `col.path.sub.:Type` | ClickHouse 25.x typed JSON dot-path extraction with explicit target cast (e.g., `attributes_extra.gen_ai.request.model.:String`, `resource_attrs.service.name.:String`). |

<!-- test -->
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

<!-- test -->
```sql
SELECT
    trace_id,
    mapKeys(attributes) AS attr_keys
FROM spans
WHERE mapContains(attributes, 'customer.tier')
LIMIT 10;
```

---

## Arithmetic operators

| Expression | Result |
| --- | --- |
| Integer `a / b` | Floating quotient, including fractional results. Use `intDiv` for truncation. |
| `a / 0` or `a % 0` | `NULL`. `intDivOrZero` explicitly returns zero. |
| Int64 `+`, `-`, `*`, unary negation | Wrap on overflow in both SQL dialects. |
| Non-finite floating arithmetic | Propagates IEEE-754 `inf`, `-inf`, and `nan` when an operand is non-finite (standalone queries, migrations outside Multi-Raft, and Multi-Raft entries at or above apply level 2); overflow from finite operands returns `NULL`. Level-1 Multi-Raft entries keep legacy `NULL`. |

<!-- test -->
```sql
-- expect [{"quotient":2.5,"bad":null,"overflow":-9223372036854775808}]
SELECT 5 / 2 AS quotient, 7 / 0 AS bad, 9223372036854775807 + 1 AS overflow;
```

<!-- test -->
```sql
-- expect [{"a":true,"b":true}]
SELECT isInfinite(inf + 1.0) AS a, isInfinite(toFloat64('inf')) AS b;
```

## Math & Histogram Bucketing Functions

| Function | Aliases | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| **`abs`** | — | `abs(x)` | `Int64 \| Float64` | Absolute value of `x`. |
| **`round`** | — | `round(x [, digits])` | `Nullable(Float64)` | Rounds `x` to `digits` decimal places (`0..=10`, default `0`). |
| **`ceil`** | `ceiling` | `ceil(x)` | `Nullable(Float64)` | Smallest integer value $\ge x$. |
| **`floor`** | — | `floor(x)` | `Nullable(Float64)` | Largest integer value $\le x$. |
| **`sqrt`** | — | `sqrt(x)` | `Nullable(Float64)` | Square root (`NULL` if $x < 0$). |
| **`ln`** | `log` | `ln(x)` | `Nullable(Float64)` | Natural logarithm $\ln(x)$ (`NULL` if $x \le 0$). As in ClickHouse, `log(x)` is the natural logarithm. |
| **`exp`** | — | `exp(x)` | `Nullable(Float64)` | $e^x$. A non-finite result is `NULL`. |
| **`log2`** | — | `log2(x)` | `Nullable(Float64)` | Base-2 logarithm (`NULL` if $x \le 0$). |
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
| **`width_bucket`** | `histogram_bucket` | `width_bucket(val, min_val, max_val, buckets)` | `Nullable(Int64)` | Assigns `val` to an equi-width histogram bucket in `1..=buckets` (`0` for underflow $< \text{min}$, `buckets + 1` for overflow $\ge \text{max}$; `buckets` clamped `1..=10000`). Supports vectorized `GROUP BY` over both core columns and shredded attributes. |

<!-- test -->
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

TrajectDB stores core span timestamps (`start_ns`, `end_ns`) and `DateTime64(9)` custom-table columns as **Unix epoch nanoseconds (`Int64`)** (never rescaled). Timestamp parsing and conversion helpers such as `toDateTime` and `toDateTime64` accept epoch seconds/milliseconds/microseconds/nanoseconds as well as ISO-8601 strings (`YYYY-MM-DD[T| ]HH:MM:SS[.frac][Z|±HH:MM]`). For untyped integers passed to `DATE_TRUNC` and `EXTRACT`, `0 < abs(v) < 1e10` scales as Unix seconds, `1e10 <= abs(v) < 1e13` scales as Unix milliseconds, and `abs(v) >= 1e13` (including near-epoch `±5e15` ns) is treated as raw Unix nanoseconds (use `fromUnixTimestamp64Micro` for explicit microsecond inputs). ISO-8601 strings are also accepted.

The two rules differ for microseconds. `toDateTime` and `toDateTime64` read an untyped integer in four bands: `abs(v) < 1e10` as seconds, `< 1e13` as milliseconds, `< 1e16` as microseconds and anything larger as nanoseconds. `DATE_TRUNC` and `EXTRACT` have no microsecond band. So `DATE_TRUNC('day', toDateTime(1710506096000000))` returns 2024-03-15, while `DATE_TRUNC('day', 1710506096000000)` reads the same number as nanoseconds and returns 1970-01-20. Incremental materialized views and custom-table TTL rules use a third set of cutoffs. Time buckets in an incremental materialized view (`toStartOfMinute`, `toStartOfHour`, `toStartOfDay` and `toStartOfInterval`) and an integer timestamp in a TTL rule, except on a `Date` or `Date32` column, read the integer below `1e11` as seconds, below `1e14` as milliseconds, below `1e17` as microseconds and anything larger as nanoseconds. So an incremental materialized view over an `Int64` microsecond column puts `1710506096000000` in the 2024-03-15 day bucket, while `DATE_TRUNC('day', ...)` over the same column in a direct query returns 1970-01-20. All three rules read values of `1e17` or more (nanoseconds from 1973-03-03 onward) as nanoseconds. For exact control in a direct query, pass `fromUnixTimestamp64Milli`, `fromUnixTimestamp64Micro` or `fromUnixTimestamp64Nano`, or store the value in a `DateTime64` column.

As in ClickHouse, `toDate`, `toStartOfYear`, `toStartOfQuarter`, and `dateAdd`/`date_add` with a whole-day unit (day, week, month, quarter or year) on a `Date` argument are declared as `Date` result columns, so ClickHouse Native clients (TCP and HTTP `FORMAT Native`) receive calendar dates. `dateAdd` with a smaller unit is declared `DateTime64(9)`. ClickHouse HTTP text and JSON formats (`TabSeparated` and its `WithNames` / `WithNamesAndTypes` forms, `CSV` and the `JSON*` formats) print a `Date` column as `YYYY-MM-DD`, as ClickHouse does. In SQL expressions and the REST `/api/v1/query` API the value is the epoch-nanosecond number listed in the table.

| Function | Aliases | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| **`now`** | — | `now()` | `Int64` | Current UTC timestamp in Unix epoch nanoseconds. |
| **`now64`** | — | `now64([precision])` | `Int64` | Current UTC timestamp in epoch nanoseconds truncated to `precision` fractional digits (`0..=9`, default `9`). |
| **`INTERVAL`** | — | `INTERVAL <n> <unit>` | `Int64` for fixed durations | Duration in nanoseconds for fixed units. Units: `nanosecond`/`ns`, `microsecond`/`us`, `millisecond`/`ms`, `second`/`s`, `minute`/`min`, `hour`/`h`, `day`/`d`, `week`/`wk`, `month`, `quarter`, `year`. Units from nanoseconds through weeks represent fixed durations. With a date or timestamp, an integer number of months, quarters or years shifts the UTC calendar date, clamps to the last valid day of the destination month and preserves the time and nanoseconds. Calendar intervals require a date or timestamp operand. A fractional count or multiplier (`INTERVAL 1.5 HOUR`, `1.5 * INTERVAL 1 HOUR`) scales a fixed duration to the nearest nanosecond; on a month, quarter or year interval it returns an error. A NULL count returns NULL. Fixed durations also return NULL for nonnumeric counts. While a replicated or Multi-Raft log entry is applied, a fractional multiplier keeps the earlier whole-number scaling and a NULL or nonnumeric count keeps the earlier one-unit count, so committed statements evaluate as they did when they were committed. Statements run as migrations (the startup migrations directory and the admin migrations endpoint) use the same apply path, so they also keep this earlier scaling and count. |
| **`toStartOfInterval`** | — | `toStartOfInterval(ts, INTERVAL n UNIT)` | `Nullable(Int64)` | Floors `ts` to an arbitrary interval boundary (exact UTC calendar math for `month`, `quarter` and `year`). Supported inside incremental Materialized Views. |
| **`toStartOfSecond`** | — | `toStartOfSecond(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to whole second. |
| **`toStartOfMinute`** | — | `toStartOfMinute(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to 1-minute boundary. |
| **`toStartOfFiveMinutes`** | — | `toStartOfFiveMinutes(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to 5-minute boundary. |
| **`toStartOfTenMinutes`** | — | `toStartOfTenMinutes(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to 10-minute boundary. |
| **`toStartOfFifteenMinutes`** | — | `toStartOfFifteenMinutes(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to 15-minute boundary. |
| **`toStartOfHour`** | — | `toStartOfHour(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to 1-hour boundary. |
| **`toStartOfDay`** | `toDate` | `toStartOfDay(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to UTC midnight. |
| **`toStartOfWeek`** | — | `toStartOfWeek(ts_ns [, mode])` | `Nullable(Int64)` | Floors `ts_ns` to start of week. Returns midnight UTC on Sunday by default. The mode must be a constant integer from 0 to 9. Even modes start on Sunday and odd modes start on Monday. A time-zone argument raises an error. |
| **`toMonday`** | — | `toMonday(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to UTC Monday midnight of its ISO week. |
| **`toLastDayOfWeek`** | — | `toLastDayOfWeek(ts_ns [, mode])` | `Nullable(Int64)` | Returns midnight UTC on Saturday by default. Even modes end on Saturday and odd modes end on Sunday. As with `toStartOfWeek`, modes must be constant integers from 0 to 9 and time-zone arguments raise an error. |
| **`toIntervalSecond`** / **`toIntervalMinute`** / **`toIntervalHour`** / **`toIntervalDay`** | — | `toIntervalMinute(n)` | `Nullable(Int64)` | Converts scalar count `n` into a nanosecond duration interval (`n * unit_ns`). |
| **`toStartOfMonth`** | — | `toStartOfMonth(ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to UTC 1st day of the month (`00:00:00`). |
| **`toStartOfQuarter`** / **`toStartOfYear`** | — | `toStartOfQuarter(ts)`, `toStartOfYear(ts)` | `Nullable(Int64)` | UTC midnight on the first day of the quarter or year, in epoch nanoseconds. Declared `Date` for a `Date` argument and `DateTime64(9)` otherwise. |
| **`toYear`** | — | `toYear(ts)` | `Nullable(Int64)` | UTC calendar year. |
| **`toMonth`** / **`toDayOfMonth`** | — | `toMonth(ts)`, `toDayOfMonth(ts)` | `Nullable(Int64)` | UTC month (`1` to `12`) or day of the month (`1` to `31`). |
| **`toDayOfWeek`** | — | `toDayOfWeek(ts)` | `Nullable(Int64)` | UTC weekday from Monday `1` to Sunday `7`, the ClickHouse default mode. Other modes are not implemented: a mode argument does not change the result. |
| **`dateAdd`** | `date_add` | `dateAdd(unit, n, ts)` | `Nullable(Int64)` | Adds `n` units to `ts` in UTC. Write the unit as a keyword (`day`) or a string (`'day'`). It accepts the `INTERVAL` units. Month, quarter and year steps clamp to the last valid day of the destination month. An unknown unit raises an error. Declared `Date` for a whole-day unit on a `Date` argument and `DateTime64(9)` otherwise. |
| **`toRelativeDayNum`** | — | `toRelativeDayNum(ts_ns)` | `Nullable(Int64)` | Number of days since the Unix epoch (`1970-01-01`). |
| **`toYYYYMM`** | — | `toYYYYMM(ts_ns)` | `Nullable(Int64)` | Encodes UTC year and month as `YYYYMM` integer (e.g., `202612`). |
| **`toYYYYMMDD`** | — | `toYYYYMMDD(ts_ns)` | `Nullable(Int64)` | Encodes UTC date as `YYYYMMDD` integer (e.g., `20261202`). |
| **`today`** / **`yesterday`** | — | `today()`, `yesterday()` | `Int64` | UTC midnight epoch ns for today / yesterday. |
| **`addDays`** / **`subtractDays`** | — | `addDays(ts, n)`, `subtractDays(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` days from `ts`. |
| **`addWeeks`** / **`subtractWeeks`** | — | `addWeeks(ts, n)`, `subtractWeeks(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` weeks from `ts`. |
| **`addMonths`** / **`subtractMonths`** | — | `addMonths(ts, n)`, `subtractMonths(ts, n)` | `Nullable(Int64)` or date string | Shifts by `n` calendar months in UTC. January 31 plus one month gives February 28 or 29. |
| **`addYears`** / **`subtractYears`** | — | `addYears(ts, n)`, `subtractYears(ts, n)` | `Nullable(Int64)` or date string | Shifts by `n` calendar years in UTC. February 29 maps to February 28 in a non-leap year. |
| **`addHours`** / **`subtractHours`** | — | `addHours(ts, n)`, `subtractHours(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` hours from `ts`. |
| **`addMinutes`** / **`subtractMinutes`** | — | `addMinutes(ts, n)`, `subtractMinutes(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` minutes from `ts`. |
| **`addSeconds`** / **`subtractSeconds`** | — | `addSeconds(ts, n)`, `subtractSeconds(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` seconds from `ts`. |
| **`addMilliseconds`** / **`subtractMilliseconds`** | — | `addMilliseconds(ts, n)`, `subtractMilliseconds(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` milliseconds from `ts`. |
| **`addMicroseconds`** / **`subtractMicroseconds`** | — | `addMicroseconds(ts, n)`, `subtractMicroseconds(ts, n)` | `Nullable(Int64)` | Adds or subtracts `n` microseconds from `ts`. |
| **`date_trunc`** | — | `date_trunc(unit, ts_ns)` | `Nullable(Int64)` | PostgreSQL-style, calendar-exact UTC truncation across `'year'`, `'quarter'`, `'month'`, `'week'` (ISO Monday), `'day'`, `'hour'`, `'minute'`, `'second'`, `'millisecond'`, `'microsecond'` (plus plural/short aliases and `'5minute'`/`'10minute'`/`'15minute'`). Unknown units fail closed with `InvalidArgument` (including on 0-row tables). `DateTime64(9)` and `start_ns`/`end_ns`/`created_ns`/`timestamp_ns` are always raw Unix ns; untyped integers scale `0 < abs(v) < 1e10` as Unix seconds, `1e10 <= abs(v) < 1e13` as Unix milliseconds, and `abs(v) >= 1e13` as raw Unix ns (matching `EXTRACT`). |
| **`time_bucket`** | — | `time_bucket(bucket_ms, ts_ns)` | `Nullable(Int64)` | Floors `ts_ns` to arbitrary millisecond bucket width (`bucket_ms >= 1`). |
| **`dateDiff`** | `date_diff` | `dateDiff(unit, start, end)` | `Nullable(Int64)` | Counts UTC unit boundaries crossed from start to end. Reversing the inputs reverses the sign. Week boundaries fall on Monday. Unknown units raise an error. See the unit table below. |
| **`formatDateTime`** | — | `formatDateTime(ts, fmt)` | `Nullable(String)` | Formats UTC timestamp `ts` using strftime/ClickHouse format tokens (`%Y`, `%m`, `%d`, `%H`, `%M`, `%S`, `%F`, `%T`, etc.; full list below). `%M` is minutes, unlike the month name in recent ClickHouse releases. Unknown tokens are echoed. |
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

See the [calendar test cases](https://github.com/future-agi/trajectdb/blob/main/tests/e2e_tra10_date_trunc.rs) for interval arithmetic and week modes.

`formatDateTime` supports `%Y` and `%y` for four- and two-digit years, `%m` for month, `%d` for day, `%H` for hour, `%M` for minute, `%S` for second, `%F` for ISO date, `%T` for clock time, `%w` for Sunday-based weekday starting at zero, `%u` for ISO weekday, `%j` for day of year and `%%` for a percent sign.

For fixed units up to a day, `dateDiff` uses `floor(end / unit) - floor(start / unit)`. Weeks count Monday boundaries. Months, quarters and years use calendar indexes. For example, `dateDiff('day', '2024-11-20T23:00:00Z', '2024-11-21T01:00:00Z')` returns 1 because the two hours span midnight. The following unit names also accept their plural forms.

| Unit | Short forms for `dateDiff` |
| :--- | :--- |
| nanosecond | `ns` |
| microsecond | `us`, `u` |
| millisecond | `ms` |
| second | `ss`, `s`, `sec` |
| minute | `mi`, `n`, `min` |
| hour | `hh`, `h`, `hr` |
| day | `dd`, `d` |
| week | `wk`, `ww` |
| month | `mm`, `m` |
| quarter | `qq`, `q` |
| year | `yy`, `yyyy` |

<!-- test -->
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
| **`toTypeName`** | `toTypeName(expr)` | `String` | Names the ClickHouse type of `expr`, such as `UInt8` for `toTypeName(1)` or the declared type of a column. When the expression does not determine the type, it names the type of the value. `NULL` gives `Nullable(Nothing)`. |
| **`CAST`** / **`::`** | `CAST(expr AS <type>)`, `CAST(expr, 'Type')`, `expr::Type` | Target type | Supports ANSI SQL and ClickHouse types including `Nullable(...)`, `LowCardinality(...)`, `Array(...)`, `UUID`, `Decimal*`, `DateTime*`, `Int*`, `UInt*`, `Float*`, `Bool`, and `String`. |
| **`toString`** / **`toUUID`** | `toString(x)`, `toUUID(x)` | `Nullable(String)` | Formats any non-`NULL` value to string. |
| **`toUUIDOrNull`** / **`toUUIDOrZero`** | `toUUIDOrNull(x)`, `toUUIDOrZero(x)` | `Nullable(String)` / `String` | Validates UUID format; returns `NULL` or nil UUID (`00000000-0000-0000-0000-000000000000`) on invalid input. |
| **`toInt8`** / **`toInt16`** / **`toInt32`** / **`toInt64`** | `toInt64(x)` | `Nullable(Int64)` | Truncates floats, parses integer/float strings; returns `NULL` on invalid string. |
| **`toInt32OrZero`** / **`toInt64OrZero`** | `toInt64OrZero(x)` | `Int64` | Returns `0` on `NULL` or unparseable string (never `NULL`). |
| **`toInt32OrNull`** / **`toInt64OrNull`** | `toInt64OrNull(x)` | `Nullable(Int64)` | Returns `NULL` on unparseable string. |
| **`toUInt8`** / **`toUInt16`** / **`toUInt32`** / **`toUInt64`** | `toUInt32(x)` | `Nullable(Int64)` | Clamps to target unsigned range (`0..=255`, `0..=65535`, `0..=4294967295`, `>= 0`). |
| **`toUInt32OrZero`** / **`toUInt64OrZero`** | `toUInt64OrZero(x)` | `Int64` | Returns `0` on `NULL`, negative, or unparseable input. |
| **`toFloat32`** / **`toFloat64`** | `toFloat64(x)` | `Nullable(Float64)` | Parses finite and IEEE-754 non-finite (`inf`, `-inf`, `nan`) floats; returns `NULL` on invalid input. Level-1 Multi-Raft entries accept finite floats only. |
| **`toFloat64OrZero`** | `toFloat64OrZero(x)` | `Float64` | Returns `0.0` on `NULL` or unparseable string. |
| **`toFloat64OrNull`** | `toFloat64OrNull(x)` | `Nullable(Float64)` | Returns `NULL` on unparseable string. |
| **`toDecimal32`** / **`toDecimal64`** / **`toDecimal128`** | `toDecimal64(x, scale)` | `Nullable(Float64)` | Parses and rounds `x` to `scale` decimal digits. |
| **`accurateCastOrNull`** | `accurateCastOrNull(x, 'Type')` | `Nullable(T)` | Strict typed conversion returning `NULL` on overflow, non-numeric text, or format mismatch. |
| **`hex`** / **`octet_length`** | `hex(x)`, `octet_length(s)` | `String` / `Int64` | Uppercase hexadecimal representation of integer/bytes, and UTF-8 byte length of string. |
| **`JSONExtractKeys`** / **`mapFromArrays`** | `JSONExtractKeys(doc [, path...])`, `mapFromArrays(keys, vals)` | `Array(String)` / `Map` | Extracts sorted JSON object keys at root or nested path; constructs an object/map by zipping parallel key and value arrays. |
| **`toNullable`** | `toNullable(x)` | `Nullable(T)` | Wraps value type as nullable (ClickHouse compatibility pass-through). |
| **`assumeNotNull`** | `assumeNotNull(x)` | `T` | Strips `Nullable(...)` wrapper (ClickHouse compatibility pass-through). |
| **`identity`** | `identity(x)` | Same as input | Returns `x` unchanged. |

<!-- test -->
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

<!-- test -->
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
| **`cityHash64`** | `cityHash64(arg1 [, arg2 ...])` | `Int64` | Deterministic 63-bit non-negative hash (backed by BLAKE3 with length-prefixed framing) over 1 or more arguments. Ideal for deterministic A/B bucketing and traffic sampling (`cityHash64(user_id) % 100 < 10`). Its output is incompatible with ClickHouse CityHash64. Preserve the original bucket or hash column during migration. |
| **`sipHash64`** | `sipHash64(arg1 [, arg2 ...])` | `Int64` | Deterministic pure-Rust **SipHash-2-4** hash over 1 or more arguments (ClickHouse-compatible bucketing/sampling hash). |
| **`generateUUIDv4`** | `generateUUIDv4()` | `String` | Generates a random RFC 4122 UUIDv4 string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`). |

<!-- test -->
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

`has`, `hasAny`, and `hasAll` compare elements with exact case and type (matching `indexOf` and `countEqual`, while preserving temporal normalization). Pass an array or separate candidates to `hasAny` and `hasAll`. For explicit case-insensitive stringified matching, use `hasCaseInsensitive`, `hasAnyCaseInsensitive`, or `hasAllCaseInsensitive`.

Higher-order array functions accept ClickHouse lambda expressions with either a single parameter (`x -> expr`) or multiple parameters (`(x, y) -> expr`) zipped across multiple arrays. Arbitrary expressions also support postfix **1-based tuple access** (`expr.1`, `expr.2`) and **expression subscripting** (`arr[idx]`, `arrayMap(...)[1]`).

| Function | Aliases | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| **`array`** | `[a, b, ...]` | `array(e1, e2, ...)` | `Array` | Constructs an array value. |
| **`tuple`** | `(a, b, ...)` | `tuple(e1, e2, ...)` | `Tuple` | Constructs a tuple value (used for composite dictionary keys, keyset comparisons, etc.). |
| **`tupleElement`** | `t.1`, `t.2` | `tupleElement(t, idx [, default])` | Element type | Extracts the **1-based** element `idx` (or named field) from tuple `t`, returning `default` if out of bounds. |
| **`tupleConcat`** | — | `tupleConcat(t1, t2, ...)` | `Tuple` | Concatenates two or more tuples into a single flat tuple. |
| **`arrayElement`** | `arr[idx]` | `arrayElement(arr, idx)` | Element type | Extracts **1-based** element `idx` (supports negative reverse indexing) from `arr`. Index zero, out-of-range indices and missing map keys return the element type’s default, including `NULL` for nullable elements. A NULL index or collection returns `NULL`. |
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
| **`has`** | `array_contains` | `has(arr, elem)` | `Bool` | Exact case- and type-sensitive membership test for `elem` inside `arr` (matching `indexOf` and `countEqual`). |
| **`hasCaseInsensitive`** | — | `hasCaseInsensitive(arr, elem)` | `Bool` | Case-insensitive stringified membership test for `elem` inside `arr`. |
| **`hasAny`** | `has_any` | `hasAny(arr, needles_or_e1 [, e2 ...])` | `Bool` | Returns `true` if `arr` contains any of the specified elements (exact case and type). |
| **`hasAnyCaseInsensitive`** | — | `hasAnyCaseInsensitive(arr, needles_or_e1 [, e2 ...])` | `Bool` | Case-insensitive variant of `hasAny`. |
| **`hasAll`** | `has_all` | `hasAll(arr, needles_or_e1 [, e2 ...])` | `Bool` | Returns `true` if `arr` contains all of the specified elements (exact case and type). |
| **`hasAllCaseInsensitive`** | — | `hasAllCaseInsensitive(arr, needles_or_e1 [, e2 ...])` | `Bool` | Case-insensitive variant of `hasAll`. |

<!-- test -->
```sql
-- expect [{"exact_diff":false,"exact_same":true,"ci_same":true,"ci_either":true,"ci_both":true}]
SELECT has(['A'],'a') AS exact_diff, has(['A'],'A') AS exact_same, hasCaseInsensitive(['A'],'a') AS ci_same, hasAnyCaseInsensitive(['A'],'a','b') AS ci_either, hasAllCaseInsensitive(['A','b'],'a','B') AS ci_both;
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

Perform $O(1)$ in-memory enrichment against dictionaries created via [`CREATE DICTIONARY`](statements-ddl.md#dictionaries-create-reload-drop-show). For `COMPLEX_KEY_HASHED()` dictionaries, pass a tuple as `key` (e.g., `tuple(org_id, model)`).

**Required privileges & row policies:** Every dictionary-reading function (`dictGet`, `dictGet<Type>`, `dictGetOrDefault`, `dictGet<Type>OrDefault`, `dictGetOrNull`, `dictHas`) enforces the same access control as reading the backing data across all query protocols (REST `/api/v1/query`, ClickHouse HTTP, ClickHouse Native TCP, PGwire, and Arrow Flight SQL):

- **Ownership precedence:** Private dictionaries created by a non-admin role (and dictionaries backed by a non-admin-owned source table) are readable only by their owning role, `can_admin` roles (subject to `SELECT` grants), and superusers.
- **Table-backed dictionaries (`SOURCE(CLICKHOUSE(TABLE '<t>'))`):** Non-superuser roles must hold `SELECT` on the source table `<t>` (or `*`), fail closed (`PermissionDenied`) if `<t>` has been dropped, renamed, or (for dictionaries loaded with `source_table_id`) recreated under a different table identity before an explicit `RELOAD DICTIONARY` (pre-upgrade dictionaries persisted without `source_table_id` skip the identity check until reloaded), and are filtered by every applicable row policy (`ON <t>`, `ON <dict>`, `ON *`, and for non-admin roles `ON spans` whenever `<t>` declares the policy column or loaded rows carry it as an extra column).
- **`INLINE()` and `FILE(...)` dictionaries:** Non-superuser roles must either own the dictionary or hold `SELECT` on the dictionary (or `*`), and are subject to any applicable row policies (`ON <dict>`, `ON *`, and non-admin `ON spans` when the dictionary declares the policy column).
- **Row-policy filtering and fail-closed denial:** Row policies are evaluated on each policy's exact filter column against the actual source row values (including `NULL` and case-insensitive column names), never against `DEFAULT`-filled attribute copies. Excluded rows appear absent (`dictHas` returns `0`, `dictGetOrNull` returns `NULL`, `dictGet` returns the attribute `DEFAULT`, and `dictGetOrDefault` returns the caller's fallback). If an applicable row policy references a column absent from the dictionary schema — or the dictionary file predates `raw_rls_v = 3` persistence (remediate existing `CLICKHOUSE(TABLE '<t>')` and `FILE(...)` dictionaries via `RELOAD DICTIONARY` / `SYSTEM RELOAD DICTIONARIES`, or recreate and repopulate pre-upgrade `INLINE()` dictionaries via `CREATE OR REPLACE DICTIONARY` + `INSERT INTO`; on Multi-Raft clusters, this remediation takes effect once the shard adopts apply level 2) — the server denies the read with `PermissionDenied`.
- **No name enumeration on lookups & management DDL:** Non-superusers receive the same `PermissionDenied` error for unauthorized and non-existent dictionary names on lookup functions (even with `GRANT SELECT ON *`). Non-admins receive uniform `PermissionDenied` for unauthorized and missing dictionaries on `SHOW CREATE DICTIONARY`, `RELOAD DICTIONARY`, and `DROP DICTIONARY` (without `IF EXISTS`; `IF EXISTS` on a missing dictionary returns `OK`), and uniform `NotFound` on `SHOW CREATE TABLE` and SQL `INSERT INTO` (outside or inside `BEGIN`, without falling through to any colliding legacy relational table); shared-namespace write/create commands (`CREATE DICTIONARY [IF NOT EXISTS]`, ClickHouse HTTP/Native streaming `INSERT`) still enforce ownership checks and may distinguish collisions for writers. `can_admin` non-superusers bypass ownership checks and `ON spans` tenant filtering (matching table `SELECT`) while remaining bound by `SELECT` grants, source-table identity, and explicit table/`*` row policies; superusers bypass all grants and row policies.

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

<!-- test -->
```sql
CREATE DICTIONARY scalar_pricing (model String, tier String, input_per_1m Float64)
PRIMARY KEY model SOURCE(INLINE()) LAYOUT(HASHED()) LIFETIME(0);
INSERT INTO scalar_pricing (model, tier, input_per_1m) VALUES ('sample','standard',1.0);
SELECT
    model,
    dictGetStringOrDefault('scalar_pricing', 'tier', model, 'unlisted') AS tier,
    SUM(input_tokens / 1000000.0 * dictGetFloat64OrDefault('scalar_pricing', 'input_per_1m', model, 0.0)) AS est_input_usd
FROM spans
WHERE dictHas('scalar_pricing', model) = 1
GROUP BY model, tier;
```

---

## Full-Text Search, Vector Distance & Introspection Functions

| Function | Aliases | Signature | Return Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| **`SEARCH_TEXT`** | `TEXT_SEARCH` | `SEARCH_TEXT(needle)` | `Bool` | Full-row case-insensitive search. Accepts exactly one argument. Searches across span and parent IDs, metadata, tags, event names and attributes, chat roles and content, tool calls, outputs and span attributes. Chat messages are matched by field value (`role`, `content`, `name`, `tool_call_id`, and each tool call's `id`, `name` and `arguments`), the same before and after a flush, in standalone schema migrations, and in Multi-Raft replicated statements once a shard adopts apply level 2; JSON key names and message `parts` are not searched. Only level-1 Multi-Raft entries during a mixed-version rolling upgrade from an earlier release keep the legacy stored-JSON byte scan so every replica applies committed level-1 entries identically. For one field use `output_text ILIKE '%term%'` or `PHRASE_SEARCH(output_text, 'term')`. Supports exact quoted phrase syntax (`SEARCH_TEXT('"rate limit exceeded"')`). Pushes down into the `.tidx` Unicode case-folded FST inverted index, skipping zero-hit segments with zero `.tseg`/Merkle reads. |
| **`BM25_SCORE`** | `BM25` | `BM25_SCORE([col,] query [, k1, b])` | `Float64` | Okapi BM25 relevance scoring (`k1=1.2`, `b=0.75` defaults) for ranking top-K search results (`ORDER BY BM25_SCORE(output_text, 'timeout retry') DESC`). `N`, `df` and `avgdl` cover every row the caller can see (after row-level security, before `WHERE` and `LIMIT`). On `FROM spans` on a single node, a `JOIN`, `ARRAY JOIN` or `SAMPLE` does not change them either: they are counted over the span rows before those clauses. Statements applied from the replicated log or run as migrations keep the earlier behaviour (statistics over the rows after the `JOIN`, `ARRAY JOIN` and `SAMPLE`), so a committed statement scores the same on every replica and version. This covers the column-less form and calls on columns of the `FROM` spans, unless the same column name is also scored on a joined table (for example `a.output_text` beside `b.output_text`). Calls on a column of a joined table or of the `ARRAY JOIN` output are not covered: their statistics come from the rows after the joins and `SAMPLE`. On spans, operator syntax (`-term`, `prefix*`, `path=value`) is applied like `MATCHES` on every query shape when `k1` and `b` are the defaults (omitted, or passed as `1.2` and `0.75`). A call with explicit non-default `k1`/`b` is never answered by a top-k route, and outside those routes operators apply only with the defaults, so combining operators with literal non-default `k1`/`b` is rejected rather than score the operators as plain words. On a multi-shard cluster each shard scores against its own corpus. Because these statistics need every row, a `BM25_SCORE` query on `spans` that is not answered from the in-memory BM25 index (see [search limits](../guides/vector-and-hybrid-search.md#limits)) reads every stored span in every segment and the memtable (every stored version under read-time last-write-wins), including spans that row-level security or `WHERE` later remove. Time-range and `trace_id` conditions do not skip segments. Each span read is charged to `max_query_memory_bytes` as a whole span (512 bytes plus its output text) before row-level security and `WHERE` run, so neither a narrower `WHERE` nor a row policy lowers this cost. Under the default 256 MiB budget such a query fails with the memory budget error, not partial results, once the node (or, on a cluster, the shard) stores about 524,000 spans, sooner when spans carry output text. |
| **`PHRASE_SEARCH`** | — | `PHRASE_SEARCH(col, phrase)` | `Bool` | Exact contiguous Unicode token-sequence phrase matching (handles `camelCase`, `snake_case`, and Unicode case folding; pushes down into `.tidx` on direct span columns). |
| **`FUZZY_SEARCH`** | — | `FUZZY_SEARCH(col, query [, max_edit_dist])` | `Bool` | Typo-tolerant Damerau-Levenshtein fuzzy search (`max_edit_dist` default `1` or auto `1..=2` by token length, using Unicode char distance). |
| **`ANY_ATTR_CONTAINS`** | `SEARCH_ALL_ATTRS` | `ANY_ATTR_CONTAINS(needle)` | `Bool` | Case-insensitive substring search across all keys/values inside `attributes`, pruned by `attr_trigram_bloom` and `.tidx`. |
| **`cosineDistance`** | — | `cosineDistance(vec_a, vec_b)` | `Nullable(Float64)` | Computes $1 - \frac{a \cdot b}{\|a\|\|b\|}$ in `[0.0, 2.0]` over two equal-length float vectors (`NULL` on mismatch or zero norm). |
| **`indexHint`** | — | `indexHint(expr)` | `Bool` | ClickHouse compatibility hint wrapper; evaluates to `true`. |
| **`version`** | — | `version()` | `String` | Returns the TrajectDB engine version string. |
| **`current_database`** | `currentDatabase` | `current_database()` | `String` | Returns the active database name (`'default'`). |
| **`current_schema`** | — | `current_schema()` | `String` | Returns the active schema name (`'public'`). |
| **`hostName`** | — | `hostName()` | `String` | Returns the current node hostname string (ClickHouse compatibility). |

<!-- test -->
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

## Extraction and spatial functions

`EXTRACT(part FROM timestamp)` reads a UTC date or time component. `ST_Distance` takes two latitude and longitude pairs and returns meters. `ST_DWithin` adds a radius in meters. The registry also includes `ST_Within_BBox`, `ST_BBox_Intersects` and `ST_IoU_3D`.

<!-- test -->
```sql
SELECT EXTRACT(YEAR FROM now()) AS year_number,
       ST_Distance(0, 0, 0, 0) AS meters,
       ST_DWithin(0, 0, 0, 0, 1) AS nearby;
```

## Limits

Check [data coercion](../reference/data-types.md) before passing raw integers into temporal functions. Calendar operations run in UTC.

## Not supported

The [porting checklist](../reference/unsupported-sql.md) lists missing function spellings and alternatives.

## See Also

- [Aggregate & Window Functions Reference](functions-aggregate.md)
- [SELECT Queries & Clauses](statements-select.md)
- [ATQL & AI Trajectory Queries](atql-and-ai-queries.md)
- [Search & Indexing Architecture](../guides/vector-and-hybrid-search.md)
