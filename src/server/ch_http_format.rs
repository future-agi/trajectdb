//! Output-format names and encoders shared by the single-node ClickHouse HTTP handler and the
//! cluster coordinator's ClickHouse HTTP front door.
//!
//! Every path that picks an output format must resolve the requested name through
//! [`canonical_clickhouse_format_name`]; a name outside the supported list is rejected with
//! ClickHouse error 73 (`UNKNOWN_FORMAT`) instead of being silently written as TabSeparated.

use std::collections::BTreeMap;

use crate::codec::json::JsonValue;

/// ClickHouse `UNKNOWN_FORMAT` exception code.
pub(crate) const CH_ERR_UNKNOWN_FORMAT: i32 = 73;

/// Resolve a user supplied format name (case-insensitive) to its canonical spelling.
/// Returns `None` for any name that is not supported, so callers must reject it.
pub(crate) fn canonical_clickhouse_format_name(fmt: &str) -> Option<&'static str> {
    Some(match fmt.trim().to_ascii_uppercase().as_str() {
        "TABSEPARATED" | "TSV" => "TabSeparated",
        "NATIVE" => "Native",
        "JSON" => "JSON",
        "JSONCOMPACT" => "JSONCompact",
        "JSONEACHROW" | "NDJSON" => "JSONEachRow",
        "JSONSTRINGSEACHROW" => "JSONStringsEachRow",
        "JSONEACHROWWITHNAMESANDTYPES" => "JSONEachRowWithNamesAndTypes",
        "JSONCOMPACTEACHROW" => "JSONCompactEachRow",
        "JSONCOMPACTEACHROWWITHNAMES" => "JSONCompactEachRowWithNames",
        "JSONCOMPACTEACHROWWITHNAMESANDTYPES" => "JSONCompactEachRowWithNamesAndTypes",
        "CSV" => "CSV",
        "CSVWITHNAMES" => "CSVWithNames",
        "TABSEPARATEDWITHNAMES" | "TSVWITHNAMES" => "TabSeparatedWithNames",
        "TABSEPARATEDWITHNAMESANDTYPES" | "TSVWITHNAMESANDTYPES" => {
            "TabSeparatedWithNamesAndTypes"
        }
        "PRETTY" => "Pretty",
        _ => return None,
    })
}

/// ClickHouse style `UNKNOWN_FORMAT` message naming the requested format.
pub(crate) fn unknown_format_message(requested: &str) -> String {
    format!(
        "Code: {CH_ERR_UNKNOWN_FORMAT}. DB::Exception: Unknown format {}. (UNKNOWN_FORMAT)",
        requested.trim()
    )
}

/// `YYYY-MM-DD` for an integer cell in a column declared `Date` / `Date32`, as ClickHouse prints it.
fn date_text(v: &JsonValue, col_type: Option<&str>) -> Option<String> {
    col_type.and_then(|t| crate::server::clickhouse_tcp::ch_date_text_cell(v, t))
}

/// Escape a string inside a ClickHouse single-quoted literal (`'...'`) for composite text formats.
fn write_ch_quoted_str(s: &str, out: &mut String) {
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            other => out.push(other),
        }
    }
    out.push('\'');
}

/// Strip `Nullable(...)` / `LowCardinality(...)` outer wrappers from a ClickHouse type name.
fn unwrap_ch_type_wrapper(mut ty: &str) -> &str {
    loop {
        let t = ty.trim();
        if let Some(inner) = t
            .strip_prefix("Nullable(")
            .or_else(|| t.strip_prefix("LowCardinality("))
            .and_then(|rest| rest.strip_suffix(')'))
        {
            ty = inner;
        } else {
            return t;
        }
    }
}

/// Split `Array(T)` -> `Some(T)`.
fn split_ch_array_elem_type(col_type: Option<&str>) -> Option<&str> {
    let t = unwrap_ch_type_wrapper(col_type?);
    let inner = t.strip_prefix("Array(")?.strip_suffix(')')?;
    Some(inner.trim())
}

/// Split `Map(K, V)` -> `Some((K, V))`, respecting nested parentheses.
fn split_ch_map_kv_types(col_type: Option<&str>) -> Option<(&str, &str)> {
    let t = unwrap_ch_type_wrapper(col_type?);
    let inner = t.strip_prefix("Map(")?.strip_suffix(')')?;
    let mut depth = 0usize;
    for (idx, b) in inner.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                return Some((inner[..idx].trim(), inner[idx + 1..].trim()));
            }
            _ => {}
        }
    }
    None
}

fn is_ch_int_key_type(key_type: Option<&str>) -> bool {
    let Some(t) = key_type.map(unwrap_ch_type_wrapper) else {
        return false;
    };
    matches!(
        t,
        "Int8" | "Int16" | "Int32" | "Int64" | "Int128" | "Int256"
            | "UInt8" | "UInt16" | "UInt32" | "UInt64" | "UInt128" | "UInt256"
    )
}

/// Render a composite value (`Array` or `Map`) or nested element in ClickHouse text syntax
/// (`['a','b']`, `{'k':'v'}`), with ClickHouse single-quote escaping for nested strings.
fn write_ch_text_element(v: &JsonValue, col_type: Option<&str>, out: &mut String) {
    match v {
        JsonValue::Null => out.push_str("NULL"),
        JsonValue::String(s) => write_ch_quoted_str(s, out),
        JsonValue::Int(i) => {
            if let Some(date) = date_text(v, col_type) {
                write_ch_quoted_str(&date, out);
            } else {
                out.push_str(&i.to_string());
            }
        }
        JsonValue::UInt(u) => out.push_str(&u.to_string()),
        JsonValue::Float(f) => out.push_str(&crate::codec::json::format_f64_shortest(*f)),
        JsonValue::Bool(b) => {
            if col_type.is_some_and(|t| unwrap_ch_type_wrapper(t).eq_ignore_ascii_case("UInt8")) {
                out.push(if *b { '1' } else { '0' });
            } else {
                out.push_str(if *b { "true" } else { "false" });
            }
        }
        JsonValue::Array(items) => {
            let elem_ty = split_ch_array_elem_type(col_type);
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_ch_text_element(item, elem_ty, out);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            let kv_ty = split_ch_map_kv_types(col_type);
            let key_is_int = is_ch_int_key_type(kv_ty.map(|(k, _)| k));
            let val_ty = kv_ty.map(|(_, val)| val);
            out.push('{');
            for (idx, (k, val)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if key_is_int && (k.parse::<i128>().is_ok() || k.parse::<u128>().is_ok()) {
                    out.push_str(k);
                } else {
                    write_ch_quoted_str(k, out);
                }
                out.push(':');
                write_ch_text_element(val, val_ty, out);
            }
            out.push('}');
        }
    }
}

/// Format an `Array` or `Map` cell in ClickHouse text syntax (`['a','b']`, `{'k':'v'}`).
pub(crate) fn format_clickhouse_composite_text(v: &JsonValue, col_type: Option<&str>) -> String {
    let mut out = String::new();
    write_ch_text_element(v, col_type, &mut out);
    out
}

/// RFC 4180 CSV field escaping for ClickHouse HTTP `CSV` / `CSVWithNames`, rendering `Array`
/// and `Map` values in ClickHouse text syntax instead of JSON syntax.
pub(crate) fn escape_clickhouse_csv_cell(v: &JsonValue, col_type: Option<&str>) -> String {
    let s = match v {
        JsonValue::Null => String::new(),
        JsonValue::Bool(b) => {
            if col_type.is_some_and(|t| unwrap_ch_type_wrapper(t).eq_ignore_ascii_case("UInt8")) {
                if *b { "1".into() } else { "0".into() }
            } else {
                b.to_string()
            }
        }
        JsonValue::Int(i) => date_text(v, col_type).unwrap_or_else(|| i.to_string()),
        JsonValue::UInt(u) => u.to_string(),
        JsonValue::Float(f) => crate::codec::json::format_f64_shortest(*f),
        JsonValue::String(x) => x.clone(),
        JsonValue::Array(_) | JsonValue::Object(_) => format_clickhouse_composite_text(v, col_type),
    };
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// One `JSONStringsEachRow` cell: every non-null value is rendered as a JSON string.
pub(crate) fn json_strings_cell(v: &JsonValue, col_type: Option<&str>) -> JsonValue {
    match v {
        JsonValue::Null => JsonValue::Null,
        JsonValue::String(s) => JsonValue::String(s.clone()),
        JsonValue::Int(i) => {
            JsonValue::String(date_text(v, col_type).unwrap_or_else(|| i.to_string()))
        }
        JsonValue::UInt(u) => JsonValue::String(u.to_string()),
        JsonValue::Float(f) => JsonValue::String(crate::codec::json::format_f64_shortest(*f)),
        JsonValue::Bool(b) => {
            if col_type.is_some_and(|t| t.eq_ignore_ascii_case("UInt8")) {
                JsonValue::String(if *b { "1" } else { "0" }.into())
            } else {
                JsonValue::String(b.to_string())
            }
        }
        JsonValue::Array(_) | JsonValue::Object(_) => {
            JsonValue::String(format_clickhouse_composite_text(v, col_type))
        }
    }
}

/// One NDJSON line (including trailing `\n`) for `JSONStringsEachRow`.
pub(crate) fn json_strings_row_line(cols: &[String], row: &[JsonValue], types: &[String]) -> String {
    let mut rm = BTreeMap::new();
    for (idx, (c, v)) in cols.iter().zip(row.iter()).enumerate() {
        rm.insert(
            c.clone(),
            json_strings_cell(v, types.get(idx).map(String::as_str)),
        );
    }
    let mut line = JsonValue::Object(rm).to_canonical_string();
    line.push('\n');
    line
}

fn escape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out
}

fn typed_cell(v: &JsonValue, col_type: Option<&str>) -> JsonValue {
    if let Some(date) = date_text(v, col_type) {
        return JsonValue::String(date);
    }
    if let JsonValue::Bool(b) = v
        && col_type.is_some_and(|t| t.eq_ignore_ascii_case("UInt8"))
    {
        return JsonValue::Int(i64::from(*b));
    }
    v.clone()
}

fn tsv_row(row: &[JsonValue], types: &[String]) -> String {
    let cells: Vec<String> = row
        .iter()
        .enumerate()
        .map(|(idx, v)| match v {
            JsonValue::Null => "\\N".into(),
            JsonValue::String(s) => escape_tsv(s),
            JsonValue::Int(i) => match date_text(v, types.get(idx).map(String::as_str)) {
                Some(date) => escape_tsv(&date),
                None => i.to_string(),
            },
            JsonValue::UInt(u) => u.to_string(),
            JsonValue::Float(f) => crate::codec::json::format_f64_shortest(*f),
            JsonValue::Bool(b) => {
                if types
                    .get(idx)
                    .is_some_and(|t| t.eq_ignore_ascii_case("UInt8"))
                {
                    if *b { "1".into() } else { "0".into() }
                } else {
                    b.to_string()
                }
            }
            JsonValue::Array(_) | JsonValue::Object(_) => {
                format_clickhouse_composite_text(v, types.get(idx).map(String::as_str))
            }
        })
        .collect();
    let mut line = cells.join("\t");
    line.push('\n');
    line
}

/// Encode a merged (positional-row) result in one of the formats the cluster coordinator does not
/// render itself. Returns `(content_type, body)`, or `None` when `canon` is not handled here.
pub(crate) fn encode_positional_rows(
    canon: &str,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    types: &[String],
) -> Option<(&'static str, Vec<u8>)> {
    let tsv_ct = "text/tab-separated-values; charset=utf-8";
    let ndjson_ct = "application/x-ndjson; charset=utf-8";
    let names_line = |sep: &str| -> String {
        let mut s = columns
            .iter()
            .map(|c| escape_tsv(c))
            .collect::<Vec<_>>()
            .join(sep);
        s.push('\n');
        s
    };
    let types_line = |sep: &str| -> String {
        let mut s = types
            .iter()
            .map(|t| escape_tsv(t))
            .collect::<Vec<_>>()
            .join(sep);
        s.push('\n');
        s
    };
    let json_arr = |items: &[String]| -> String {
        let mut s = JsonValue::Array(items.iter().cloned().map(JsonValue::String).collect())
            .to_canonical_string();
        s.push('\n');
        s
    };
    match canon {
        "TabSeparated" | "TabSeparatedWithNames" | "TabSeparatedWithNamesAndTypes" => {
            let mut out = String::new();
            if !columns.is_empty() && canon != "TabSeparated" {
                out.push_str(&names_line("\t"));
                if canon == "TabSeparatedWithNamesAndTypes" {
                    out.push_str(&types_line("\t"));
                }
            }
            for r in rows {
                out.push_str(&tsv_row(r, types));
            }
            Some((tsv_ct, out.into_bytes()))
        }
        "JSONStringsEachRow" => {
            let mut out = String::new();
            for r in rows {
                out.push_str(&json_strings_row_line(columns, r, types));
            }
            Some((ndjson_ct, out.into_bytes()))
        }
        "JSONEachRowWithNamesAndTypes" => {
            let mut out = String::new();
            if !columns.is_empty() {
                out.push_str(&json_arr(columns));
                out.push_str(&json_arr(types));
            }
            for r in rows {
                let mut rm = BTreeMap::new();
                for (idx, (c, v)) in columns.iter().zip(r.iter()).enumerate() {
                    rm.insert(c.clone(), typed_cell(v, types.get(idx).map(String::as_str)));
                }
                out.push_str(&JsonValue::Object(rm).to_canonical_string());
                out.push('\n');
            }
            Some((ndjson_ct, out.into_bytes()))
        }
        "JSONCompactEachRow"
        | "JSONCompactEachRowWithNames"
        | "JSONCompactEachRowWithNamesAndTypes" => {
            let mut out = String::new();
            if !columns.is_empty() && canon != "JSONCompactEachRow" {
                out.push_str(&json_arr(columns));
                if canon == "JSONCompactEachRowWithNamesAndTypes" {
                    out.push_str(&json_arr(types));
                }
            }
            for r in rows {
                let arr = JsonValue::Array(
                    r.iter()
                        .enumerate()
                        .map(|(idx, v)| typed_cell(v, types.get(idx).map(String::as_str)))
                        .collect(),
                );
                out.push_str(&arr.to_canonical_string());
                out.push('\n');
            }
            Some((ndjson_ct, out.into_bytes()))
        }
        "Pretty" => {
            let res = crate::query::executor::QueryResult {
                columns: columns.to_vec(),
                rows: rows.to_vec(),
                elapsed_ms: 0.0,
                segments_scanned: 0,
                segments_pruned: 0,
                text_output: None,
                extra_json: None,
            };
            Some((
                "text/plain; charset=utf-8",
                res.render_ascii().into_bytes(),
            ))
        }
        "Native" => {
            let row_maps: Vec<crate::server::clickhouse_tcp::RowMap> = rows
                .iter()
                .map(|r| {
                    let mut rm = crate::server::clickhouse_tcp::RowMap::new();
                    for (c, v) in columns.iter().zip(r.iter()) {
                        rm.insert(c.clone(), v.clone());
                    }
                    rm
                })
                .collect();
            Some((
                "application/octet-stream",
                crate::server::clickhouse_tcp::encode_http_native_block_with_hints(
                    columns, &row_maps, types,
                ),
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Text and JSON formats print an integer cell under a declared `Date` type as a calendar date;
    // a `DateTime64(9)` cell stays the integer and a NULL stays NULL.
    #[test]
    fn positional_text_formats_print_declared_date_as_calendar_date() {
        const DAY_NS: i64 = 86_400_000_000_000;
        let columns = ["d".to_string(), "h".to_string(), "n".to_string()];
        let types = [
            "Date".to_string(),
            "DateTime64(9)".to_string(),
            "Nullable(Date)".to_string(),
        ];
        let rows = [vec![
            JsonValue::Int(20_044 * DAY_NS),
            JsonValue::Int(20_044 * DAY_NS + 3_600_000_000_000),
            JsonValue::Null,
        ]];
        let body = |canon: &str| -> String {
            let (_, bytes) = encode_positional_rows(canon, &columns, &rows, &types).unwrap();
            String::from_utf8(bytes).unwrap()
        };

        assert_eq!(body("TabSeparated"), "2024-11-17\t1731805200000000000\t\\N\n");
        assert_eq!(
            body("TabSeparatedWithNamesAndTypes"),
            "d\th\tn\nDate\tDateTime64(9)\tNullable(Date)\n2024-11-17\t1731805200000000000\t\\N\n"
        );

        let compact = crate::codec::json::parse(body("JSONCompactEachRow").trim_end()).unwrap();
        let cells = compact.as_array().unwrap();
        assert_eq!(cells[0].as_str(), Some("2024-11-17"));
        assert_eq!(cells[1].as_i64(), Some(1_731_805_200_000_000_000));
        assert!(matches!(cells[2], JsonValue::Null));

        let strings = crate::codec::json::parse(body("JSONStringsEachRow").trim_end()).unwrap();
        assert_eq!(strings.get("d").and_then(|v| v.as_str()), Some("2024-11-17"));
        assert_eq!(strings.get("h").and_then(|v| v.as_str()), Some("1731805200000000000"));

        let typed = body("JSONEachRowWithNamesAndTypes");
        let data_line = typed.lines().nth(2).unwrap();
        let row = crate::codec::json::parse(data_line).unwrap();
        assert_eq!(row.get("d").and_then(|v| v.as_str()), Some("2024-11-17"));
        assert_eq!(row.get("h").and_then(|v| v.as_i64()), Some(1_731_805_200_000_000_000));
    }
}
