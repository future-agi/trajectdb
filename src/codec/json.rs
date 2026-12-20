//! Pure-Rust RFC 8259 JSON parser, deterministic canonical serializer, and JSONPath evaluator.

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{DbError, Result};

/// Canonical shortest round-trip float-to-text formatter (TRA-49).
///
/// Uses Rust's shortest-representation `f64::Display` (exact IEEE-754 round-trip for every
/// finite value, including subnormals, `1e-12..1e300`, integers, and negatives; `0.5` -> `"0.5"`).
/// Shared across SQL `format_cell` (`toString`/`CAST`/`||`/`concat`/`LIKE`), `.tidx` FST indexing,
/// attribute trigram blooms, and distributed coordinator evaluation so runtime evaluation and
/// index pruning always agree.
#[inline]
pub fn format_f64_shortest(f: f64) -> String {
    f.to_string()
}

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

/// Numeric arrow steps are encoded as dotted components by the SQL parser.
/// A numeric step may address an array or an object with a numeric key.
#[cfg(feature = "full")]
pub(crate) fn path_may_index_array(path: &str) -> bool {
    path.contains('[')
        || path.split('.').skip(1).any(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
        })
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(i) => Some(*i),
            JsonValue::Float(f) if f.fract() == 0.0 && *f >= i64::MIN as f64 && *f <= i64::MAX as f64 => {
                Some(*f as i64)
            }
            JsonValue::String(s) => s.parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Int(i) if *i >= 0 => Some(*i as u64),
            JsonValue::Float(f) if f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f <= u64::MAX as f64 => {
                Some(*f as u64)
            }
            JsonValue::String(s) => s.parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Float(f) => Some(*f),
            JsonValue::Int(i) => Some(*i as f64),
            JsonValue::String(s) => s.parse::<f64>().ok(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(m) => m.get(key),
            _ => None,
        }
    }

    pub fn get_index(&self, idx: usize) -> Option<&JsonValue> {
        match self {
            JsonValue::Array(a) => a.get(idx),
            _ => None,
        }
    }

    /// Evaluate a JSONPath expression like `$.output.steps[1].error.code` or `output.code`.
    pub fn json_path(&self, path: &str) -> Option<&JsonValue> {
        let mut curr = self;
        let trimmed = path.trim().strip_prefix('$').unwrap_or(path.trim());
        let trimmed = trimmed.strip_prefix('.').unwrap_or(trimmed);
        if trimmed.is_empty() {
            return Some(curr);
        }
        for segment in trimmed.split('.') {
            if segment.is_empty() {
                continue;
            }
            if let Some(bracket_pos) = segment.find('[') {
                let field = &segment[..bracket_pos];
                if !field.is_empty() {
                    curr = curr.get(field)?;
                }
                let mut rest = &segment[bracket_pos..];
                while let Some(start) = rest.find('[') {
                    let end = rest[start..].find(']')? + start;
                    let idx_str = &rest[start + 1..end];
                    let idx: usize = idx_str.parse().ok()?;
                    curr = curr.get_index(idx)?;
                    rest = &rest[end + 1..];
                }
            } else if matches!(curr, JsonValue::Array(_)) {
                curr = curr.get_index(segment.parse().ok()?)?;
            } else {
                curr = curr.get(segment)?;
            }
        }
        Some(curr)
    }

    /// Flatten leaf paths and values for inverted JSON-path indexing with strict depth/leaf/length
    /// bounds so hostile nested JSON payloads can NEVER amplify intermediate memory!
    pub fn flatten_paths(&self, prefix: &str, out: &mut Vec<(String, String)>) {
        const MAX_FLATTEN_DEPTH: usize = 16;
        const MAX_FLATTEN_LEAVES: usize = 256;
        const MAX_FLATTEN_PATH_LEN: usize = 256;
        const MAX_FLATTEN_VAL_LEN: usize = 512;

        fn walk(
            val: &JsonValue,
            prefix: &str,
            depth: usize,
            out: &mut Vec<(String, String)>,
        ) {
            if depth > MAX_FLATTEN_DEPTH
                || out.len() >= MAX_FLATTEN_LEAVES
                || prefix.len() > MAX_FLATTEN_PATH_LEN
            {
                return;
            }
            match val {
                JsonValue::Null => {}
                JsonValue::Bool(b) => out.push((prefix.to_string(), b.to_string())),
                JsonValue::Int(i) => out.push((prefix.to_string(), i.to_string())),
                JsonValue::Float(f) => out.push((prefix.to_string(), format!("{f}"))),
                JsonValue::String(s) => {
                    let clipped = if s.len() > MAX_FLATTEN_VAL_LEN {
                        let mut end = MAX_FLATTEN_VAL_LEN;
                        while end > 0 && !s.is_char_boundary(end) {
                            end -= 1;
                        }
                        s[..end].to_string()
                    } else {
                        s.clone()
                    };
                    out.push((prefix.to_string(), clipped));
                }
                JsonValue::Array(arr) => {
                    for (i, item) in arr.iter().enumerate() {
                        if out.len() >= MAX_FLATTEN_LEAVES {
                            break;
                        }
                        let p = if prefix.is_empty() {
                            format!("[{i}]")
                        } else {
                            format!("{prefix}[{i}]")
                        };
                        walk(item, &p, depth + 1, out);
                    }
                }
                JsonValue::Object(map) => {
                    for (k, v) in map {
                        if out.len() >= MAX_FLATTEN_LEAVES {
                            break;
                        }
                        let p = if prefix.is_empty() {
                            k.clone()
                        } else {
                            format!("{prefix}.{k}")
                        };
                        walk(v, &p, depth + 1, out);
                    }
                }
            }
        }
        walk(self, prefix, 0, out);
    }

    /// Deterministic compact JSON string (keys sorted via BTreeMap).
    pub fn to_canonical_string(&self) -> String {
        let mut out = String::new();
        self.write_compact(&mut out);
        out
    }

    /// Pretty-printed JSON string.
    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    pub(crate) fn write_compact(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonValue::Int(i) => out.push_str(&i.to_string()),
            JsonValue::Float(f) => {
                if f.is_finite() {
                    let s = f.to_string();
                    out.push_str(&s);
                    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                        out.push_str(".0");
                    }
                } else {
                    out.push_str("null");
                }
            }
            JsonValue::String(s) => write_escaped_str(s, out),
            JsonValue::Array(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_compact(out);
                }
                out.push(']');
            }
            JsonValue::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(k, out);
                    out.push(':');
                    v.write_compact(out);
                }
                out.push('}');
            }
        }
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            JsonValue::Array(arr) if !arr.is_empty() => {
                out.push_str("[\n");
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    for _ in 0..indent + 2 {
                        out.push(' ');
                    }
                    item.write_pretty(out, indent + 2);
                }
                out.push('\n');
                for _ in 0..indent {
                    out.push(' ');
                }
                out.push(']');
            }
            JsonValue::Object(map) if !map.is_empty() => {
                out.push_str("{\n");
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    for _ in 0..indent + 2 {
                        out.push(' ');
                    }
                    write_escaped_str(k, out);
                    out.push_str(": ");
                    v.write_pretty(out, indent + 2);
                }
                out.push('\n');
                for _ in 0..indent {
                    out.push(' ');
                }
                out.push('}');
            }
            _ => self.write_compact(out),
        }
    }
}

/// Record any non-finite `JsonValue::Float` values inside `val` as
/// `[path, "NaN" | "Infinity" | "-Infinity"]` entries so JSON serialization can persist
/// IEEE float specials losslessly without colliding with string values.
#[cfg(feature = "full")]
pub(crate) fn collect_non_finite_floats(val: &JsonValue) -> Vec<JsonValue> {
    fn walk(v: &JsonValue, path: &mut Vec<JsonValue>, out: &mut Vec<JsonValue>) {
        match v {
            JsonValue::Float(f) if !f.is_finite() => {
                let tag = if f.is_nan() {
                    "NaN"
                } else if *f == f64::INFINITY {
                    "Infinity"
                } else {
                    "-Infinity"
                };
                out.push(JsonValue::Array(vec![
                    JsonValue::Array(path.clone()),
                    JsonValue::String(tag.into()),
                ]));
            }
            JsonValue::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    path.push(JsonValue::Int(i as i64));
                    walk(item, path, out);
                    path.pop();
                }
            }
            JsonValue::Object(map) => {
                for (k, item) in map {
                    path.push(JsonValue::String(k.clone()));
                    walk(item, path, out);
                    path.pop();
                }
            }
            _ => {}
        }
    }
    let mut path = Vec::new();
    let mut out = Vec::new();
    walk(val, &mut path, &mut out);
    out
}

/// Restore non-finite `JsonValue::Float` entries captured by [`collect_non_finite_floats`].
#[cfg(feature = "full")]
pub(crate) fn restore_non_finite_floats(root: &mut JsonValue, entries: &[JsonValue]) {
    for entry in entries {
        let Some(pair) = entry.as_array() else {
            continue;
        };
        if pair.len() != 2 {
            continue;
        }
        let Some(path) = pair[0].as_array() else {
            continue;
        };
        let Some(tag) = pair[1].as_str() else {
            continue;
        };
        let f = match tag {
            "NaN" => f64::NAN,
            "Infinity" => f64::INFINITY,
            "-Infinity" => f64::NEG_INFINITY,
            _ => continue,
        };
        let mut cur = root;
        let mut ok = true;
        for step in path {
            match (cur, step) {
                (JsonValue::Object(map), JsonValue::String(k)) => {
                    if let Some(next) = map.get_mut(k) {
                        cur = next;
                    } else {
                        ok = false;
                        break;
                    }
                }
                (JsonValue::Array(arr), JsonValue::Int(idx)) if *idx >= 0 => {
                    if let Some(next) = arr.get_mut(*idx as usize) {
                        cur = next;
                    } else {
                        ok = false;
                        break;
                    }
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            *cur = JsonValue::Float(f);
        }
    }
}

/// Estimate payload size for batch limits without serializing nested values.
#[cfg(feature = "full")]
pub(crate) fn estimate_json_value_bytes(v: &JsonValue) -> usize {
    match v {
        JsonValue::Null | JsonValue::Bool(_) => 4,
        JsonValue::Int(_) | JsonValue::Float(_) => 10,
        JsonValue::String(s) => s.len().saturating_add(6),
        JsonValue::Array(arr) => arr
            .iter()
            .fold(8usize, |acc, x| acc.saturating_add(estimate_json_value_bytes(x))),
        JsonValue::Object(map) => map.iter().fold(8usize, |acc, (k, x)| {
            acc.saturating_add(k.len())
                .saturating_add(estimate_json_value_bytes(x))
                .saturating_add(4)
        }),
    }
}

impl fmt::Display for JsonValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

pub fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let v = c as u32;
                out.push_str("\\u00");
                out.push(HEX[((v >> 4) & 0xF) as usize] as char);
                out.push(HEX[(v & 0xF) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(target_arch = "wasm32")]
#[inline(never)]
fn json_err(msg: &'static str) -> DbError {
    DbError::Json(msg.into())
}

/// Parse a JSON string into `JsonValue`.
pub fn parse(input: &str) -> Result<JsonValue> {
    let mut parser = Parser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        #[cfg(target_arch = "wasm32")]
        return Err(json_err("trailing JSON bytes"));
        #[cfg(not(target_arch = "wasm32"))]
        return Err(DbError::Json(format!(
            "trailing characters at byte {}",
            parser.pos
        )));
    }
    Ok(val)
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue> {
        if self.depth > 128 {
            return Err(DbError::Json("maximum nesting depth exceeded".into()));
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| DbError::Json("unexpected EOF".into()))?;
        match b {
            b'n' => self.parse_null(),
            b't' | b'f' => self.parse_bool(),
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => {
                #[cfg(target_arch = "wasm32")]
                {
                    Err(json_err("unexpected JSON byte"))
                }
                #[cfg(not(target_arch = "wasm32"))]
                {
                    Err(DbError::Json(format!(
                        "unexpected byte '{}' at {}",
                        b as char, self.pos
                    )))
                }
            }
        }
    }

    fn parse_null(&mut self) -> Result<JsonValue> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(JsonValue::Null)
        } else {
            #[cfg(target_arch = "wasm32")]
            {
                Err(json_err("invalid JSON literal"))
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                Err(DbError::Json(format!("invalid literal at {}", self.pos)))
            }
        }
    }

    fn parse_bool(&mut self) -> Result<JsonValue> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(JsonValue::Bool(true))
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(JsonValue::Bool(false))
        } else {
            #[cfg(target_arch = "wasm32")]
            {
                Err(json_err("invalid JSON boolean"))
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                Err(DbError::Json(format!("invalid boolean at {}", self.pos)))
            }
        }
    }

    fn parse_string(&mut self) -> Result<String> {
        if self.peek() != Some(b'"') {
            return Err(DbError::Json("expected '\"'".into()));
        }
        self.pos += 1;
        let first_start = self.pos;
        let bytes = self.bytes;
        let len = bytes.len();
        // Fast path: scan directly until first `"`, `\`, or control char (0 allocations if unescaped!).
        while self.pos < len {
            let b = bytes[self.pos];
            if b == b'"' || b == b'\\' || b < 0x20 {
                break;
            }
            self.pos += 1;
        }
        if self.pos >= len {
            return Err(DbError::Json("unterminated string".into()));
        }
        if bytes[self.pos] == b'"' {
            let s = self.src[first_start..self.pos].to_string();
            self.pos += 1;
            return Ok(s);
        }
        // Slow path (escaped string): `src` is already guaranteed valid UTF-8 and every break byte
        // is ASCII (< 0x80), so `&self.src[start..self.pos]` is always a valid UTF-8 slice!
        let mut out = String::with_capacity((self.pos - first_start).saturating_add(64));
        if self.pos > first_start {
            out.push_str(&self.src[first_start..self.pos]);
        }
        loop {
            if self.pos >= len {
                return Err(DbError::Json("unterminated string".into()));
            }
            let b = bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                #[cfg(target_arch = "wasm32")]
                return Err(json_err("unescaped control char"));
                #[cfg(not(target_arch = "wasm32"))]
                return Err(DbError::Json(format!("unescaped control char 0x{b:02x}")));
            }
            // Escape sequence (`b == b'\\'`)
            self.pos += 1;
            if self.pos >= len {
                return Err(DbError::Json("unterminated escape".into()));
            }
            let esc = bytes[self.pos];
            self.pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0C'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let cp = self.parse_hex4()?;
                    if (0xD800..=0xDBFF).contains(&cp) {
                        // High surrogate
                        if self.pos + 6 <= len
                            && bytes[self.pos] == b'\\'
                            && bytes[self.pos + 1] == b'u'
                        {
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if (0xDC00..=0xDFFF).contains(&low) {
                                let combined =
                                    0x10000 + (((cp as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| DbError::Json("invalid surrogate pair".into()))?;
                                out.push(ch);
                                // Resume scanning unescaped run
                                let seg_start = self.pos;
                                while self.pos < len {
                                    let b2 = bytes[self.pos];
                                    if b2 == b'"' || b2 == b'\\' || b2 < 0x20 {
                                        break;
                                    }
                                    self.pos += 1;
                                }
                                if self.pos > seg_start {
                                    out.push_str(&self.src[seg_start..self.pos]);
                                }
                                continue;
                            }
                        }
                        return Err(DbError::Json("unpaired UTF-16 high surrogate".into()));
                    }
                    let ch = char::from_u32(cp as u32)
                        .ok_or_else(|| DbError::Json("invalid unicode scalar".into()))?;
                    out.push(ch);
                }
                _ => {
                    #[cfg(target_arch = "wasm32")]
                    return Err(json_err("invalid JSON escape"));
                    #[cfg(not(target_arch = "wasm32"))]
                    return Err(DbError::Json(format!("invalid escape \\{}", esc as char)));
                }
            }
            let seg_start = self.pos;
            while self.pos < len {
                let b2 = bytes[self.pos];
                if b2 == b'"' || b2 == b'\\' || b2 < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            if self.pos > seg_start {
                out.push_str(&self.src[seg_start..self.pos]);
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        if self.pos + 4 > self.bytes.len() {
            return Err(DbError::Json("truncated \\uXXXX escape".into()));
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| DbError::Json("invalid hex in \\uXXXX".into()))?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| DbError::Json("invalid hex in \\uXXXX".into()))
    }

    fn parse_number(&mut self) -> Result<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'0'..=b'9' => self.pos += 1,
                b'.' | b'e' | b'E' => {
                    is_float = true;
                    self.pos += 1;
                    if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| DbError::Json("invalid number".into()))?;
        if !is_float
            && let Ok(i) = s.parse::<i64>() {
                return Ok(JsonValue::Int(i));
            }
        let f = s.parse::<f64>().map_err(|_| {
            #[cfg(target_arch = "wasm32")]
            {
                json_err("invalid JSON number")
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                DbError::Json(format!("invalid number '{s}'"))
            }
        })?;
        if !f.is_finite() {
            #[cfg(target_arch = "wasm32")]
            return Err(json_err("non-finite JSON number"));
            #[cfg(not(target_arch = "wasm32"))]
            return Err(DbError::Json(format!("non-finite JSON number '{s}'")));
        }
        Ok(JsonValue::Float(f))
    }

    fn parse_array(&mut self) -> Result<JsonValue> {
        self.pos += 1; // '['
        self.depth += 1;
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(arr));
        }
        loop {
            arr.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(arr));
                }
                _ => {
                    #[cfg(target_arch = "wasm32")]
                    return Err(json_err("expected ',' or ']'"));
                    #[cfg(not(target_arch = "wasm32"))]
                    return Err(DbError::Json(format!("expected ',' or ']' at {}", self.pos)));
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue> {
        self.pos += 1; // '{'
        self.depth += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                #[cfg(target_arch = "wasm32")]
                return Err(json_err("expected ':'"));
                #[cfg(not(target_arch = "wasm32"))]
                return Err(DbError::Json(format!("expected ':' at {}", self.pos)));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    #[cfg(target_arch = "wasm32")]
                    return Err(json_err("expected ',' or '}'"));
                    #[cfg(not(target_arch = "wasm32"))]
                    return Err(DbError::Json(format!("expected ',' or '}}' at {}", self.pos)));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_json_parse_serialize_and_path() {
        let raw = r#"{"b": [1, {"x": "hello\n\uD83D\uDE80"}], "a": 42, "c": -3.14, "d": true, "e": null}"#;
        let v = parse(raw).unwrap();
        assert_eq!(v.json_path("$.b[1].x").and_then(|x| x.as_str()), Some("hello\n🚀"));
        assert_eq!(v.json_path("a").and_then(|x| x.as_i64()), Some(42));
        let canon = v.to_canonical_string();
        let reparsed = parse(&canon).unwrap();
        assert_eq!(v, reparsed);
    }
}
