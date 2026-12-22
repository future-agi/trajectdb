# SQL differences from ClickHouse and PostgreSQL

Check both the SQL dialect and the wire protocol when porting a query. The [SELECT reference](../sql/statements-select.md) describes the endpoint defaults.

## Quoting and missing fields

Use bare names or backticks for identifiers. In an expression, `"dummy"` evaluates to text even via PGwire. Standard SQL requests treat backslashes literally inside plain single quotes. Use `E'line\nbreak'` for an escape string. ClickHouse HTTP and Native TCP decode backslash escapes in ordinary quoted strings.

<!-- test -->
```sql
-- expect [{"literal_name":"dummy","actual":0,"absent":null}]
SELECT "dummy" AS literal_name, `dummy` AS actual, missing AS absent
FROM system.one;
```

The row contains the text `dummy`, the number zero and `NULL`. A misspelled column can silently remove rows in a filter. Check `DESCRIBE` before relying on a result.

## Expressions and aggregates

| Feature | TrajectDB behavior | Migration guidance |
| --- | --- | --- |
| Integer division | `5 / 2` is `2.5`. Division by zero returns `NULL`. | Use `intDiv` to truncate the quotient. |
| Integer overflow | Signed 64-bit addition, subtraction, multiplication and negation wrap. | Check bounds before arithmetic. |
| `stddev`, `var`, `variance` | Population denominator. PostgreSQL's `stddev` and `variance` use the sample denominator. | Choose `stddevSamp` or `varSamp` explicitly. |
| Ordered percentiles | `PERCENTILE_DISC` selects an observation. `PERCENTILE_CONT` interpolates. | Check the [rank and state rules](../sql/functions-aggregate.md) before substituting `quantileExact`. |
| `has`, `hasAny`, `hasAll` | Compare lowercased text. The last two take separate search arguments. | Pass scalar arguments and test mixed types. |
| `cityHash64` | Computes a truncated, framed BLAKE3 digest. | Preserve existing ClickHouse hash columns if bucket assignment matters. |
| `JSONExtract` | Missing paths can return `NULL`, including a requested `String`. Typed helper defaults differ. | Use `JSONHas` to separate absence from explicit defaults and `coalesce` to choose a fallback. |
| Regex `.` | In Standard SQL dialect (`/api/v1/query`, PostgreSQL wire, embedded `TrajectDb::query`), `.` matches any character except `\n`. In ClickHouse SQL dialect (ClickHouse HTTP and Native TCP), `.` matches `\n` by default, matching ClickHouse RE2 `dot_nl` semantics. Persisted custom-table `TTL ... DELETE WHERE` predicates always validate and evaluate dialect-neutrally with `dot_nl = false`. | Add `\n` as an explicit alternative to `.` in Standard SQL when a match must cross a line break, or prefix a pattern with `(?-s)` in ClickHouse dialect to exclude `\n`. |
| Regex `\s` and `\S` | `\s` matches any Unicode whitespace character, including `\v` and U+00A0. RE2, which ClickHouse uses, matches only `[\t\n\f\r ]`. `\d` and `\w` are ASCII-only in both. | Write the explicit class `[\t\n\x0C\r ]` when the RE2 set is needed. |

## Times and intervals

- Calendar functions use UTC. Zone names in type declarations do not convert values to local time. Normalize timestamps before loading.
- `dateDiff` supports fixed duration units (`nanosecond` through `week`) as well as calendar `month`, `quarter`, and `year` boundaries in UTC (for example, `dateDiff('month', '2024-01-31', '2024-02-01')` returns `1`).
- `INTERVAL` with months, quarters or years moves by calendar units and clamps to a valid day. Days through weeks are fixed durations.
- In `formatDateTime`, `%M` means minutes. ClickHouse may use it for a month name. Unknown tokens are copied to the result.

<!-- test -->
```sql
-- expect [{"days":1,"months":1,"formatted":"30 %Q","absent":null}]
SELECT dateDiff('day','2024-01-31','2024-02-01') AS days,
       dateDiff('month','2024-01-31','2024-02-01') AS months,
       formatDateTime('2024-01-01T12:30:00Z','%M %Q') AS formatted,
       JSONExtract('{}','missing','String') AS absent;
```

## Limits

The examples describe single-node SQL. Check [data coercion](data-types.md) separately from expression semantics and native wire types.

## Not supported

See [unsupported and ignored SQL](unsupported-sql.md) for syntax changes and alternatives.
