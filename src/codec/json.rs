//! Pure-Rust RFC 8259 JSON parser, deterministic canonical serializer, and JSONPath evaluator.

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{DbError, Result};

/// Canonical shortest round-trip float-to-text formatter.
///
/// Uses Rust's shortest-representation `f64::Display` (exact IEEE-754 round-trip for every
/// finite value, including subnormals, `1e-12..1e300`, integers, and negatives; `0.5` -> `"0.5"`).
/// Shared across SQL `format_cell` (`toString`/`CAST`/`||`/`concat`/`LIKE`), `.tidx` FST indexing,
/// attribute trigram blooms, and distributed coordinator evaluation so runtime evaluation and
/// index pruning always agree.
#[inline]
pub fn format_f64_shortest(f: f64) -> String {
    #[cfg(feature = "full")]
    {
        if !f.is_finite() {
            if crate::cluster::apply_level::non_finite_float_semantics_enabled() {
                if f.is_nan() {
                    return "nan".to_string();
                } else if f.is_sign_negative() {
                    return "-inf".to_string();
                } else {
                    return "inf".to_string();
                }
            }
            return f.to_string();
        }
    }
    f.to_string()
}

/// Strip an optional JSONPath root prefix from `path`.
///
/// Trims surrounding whitespace, strips a leading `$` only when it is the entire path or is
/// followed by `.` or `[`, and then strips one leading `.`. Any other leading `$` belongs to
/// the key name and is kept unless pre-level-3 replicated apply semantics
/// (`legacy_dotted_attr_row_path_active()`) are active on a `full` build. Edge builds always
/// keep a leading `$` that starts a key name.
#[inline]
pub(crate) fn strip_json_path_root(path: &str) -> &str {
    let trimmed = path.trim();
    let rest = if let Some(after_dollar) = trimmed.strip_prefix('$') {
        if after_dollar.is_empty()
            || after_dollar.starts_with('.')
            || after_dollar.starts_with('[')
        {
            after_dollar
        } else {
            #[cfg(feature = "full")]
            {
                if crate::cluster::apply_level::legacy_dotted_attr_row_path_active() {
                    after_dollar
                } else {
                    trimmed
                }
            }
            #[cfg(not(feature = "full"))]
            {
                trimmed
            }
        }
    } else {
        trimmed
    };
    rest.strip_prefix('.').unwrap_or(rest)
}

/// [`JsonValue::json_path`] on an object whose members are at hand as a borrowed map. Follows
/// references, so nothing is copied unless the path names the whole object.
#[cfg(feature = "full")]
pub(crate) fn json_path_in_map<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    path: &str,
) -> Option<std::borrow::Cow<'a, JsonValue>> {
    use std::borrow::Cow;
    let rest = strip_json_path_root(path).trim_start_matches('.');
    if rest.is_empty() {
        return Some(Cow::Owned(JsonValue::Object(map.clone())));
    }
    if rest.starts_with('[') {
        // An object has no index.
        return None;
    }
    let field = &rest[..rest.find(['.', '[']).unwrap_or(rest.len())];
    map.get(field)?
        .walk_json_path(&rest[field.len()..])
        .map(Cow::Borrowed)
}

/// Internal sentinel object key used by [`JsonValue::to_internal_string`] and [`parse_internal`]
/// to round-trip IEEE-754 non-finite `f64` bit patterns (`+inf`, `-inf`, quiet/signaling `NaN`
/// with exact payloads) losslessly inside valid RFC-8259 JSON frames (WAL, `.ctseg`, `.tseg`).
/// Any user object key starting with [`INTERNAL_KEY_PREFIX`] is prefix-escaped with
/// [`INTERNAL_KEY_ESCAPE_PREFIX`] on encode and unescaped on decode so user JSON objects can
/// never forge or collide with the internal float tag.
#[cfg(feature = "full")]
const INTERNAL_F64_BITS_KEY: &str = "\0__tdb_f64_bits";
#[cfg(feature = "full")]
const INTERNAL_KEY_PREFIX: &str = "\0__tdb_";
#[cfg(feature = "full")]
const INTERNAL_KEY_ESCAPE_PREFIX: &str = "\0__tdb_esc_";
/// Per-record format marker prefixed by [`JsonValue::to_tagged_internal_string`] ONLY when a
/// stored JSON payload uses internal non-finite float / key-escape encoding. Because RFC-8259
/// JSON can never start with a NUL byte (`0x00`), [`parse_tagged_internal`] can distinguish
/// newly encoded records from every pre-upgrade canonical record without ever reinterpreting
/// literal `\0__tdb_f64_bits` or `\0__tdb_esc_*` keys stored before the upgrade.
#[cfg(feature = "full")]
pub const INTERNAL_STORAGE_PREFIX: &str = "\0__tdb_v1:";

#[cfg(feature = "full")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonFiniteWriteMode {
    JsonNull,
    InternalBits,
    Text,
}

#[derive(Debug)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    /// Unsigned 64-bit integer strictly greater than `i64::MAX as u64`.
    /// Use [`JsonValue::from_u64`] to preserve canonical representation across `0..=i64::MAX`.
    #[cfg(feature = "full")]
    UInt(u64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Iteratively drop a potentially deeply nested `JsonValue` without using O(depth) stack.
    pub fn drop_iterative(mut self) {
        let mut stack: Vec<JsonValue> = match &mut self {
            JsonValue::Array(arr) if !arr.is_empty() => std::mem::take(arr),
            JsonValue::Object(map) if !map.is_empty() => {
                std::mem::take(map).into_values().collect()
            }
            _ => return,
        };
        while let Some(mut val) = stack.pop() {
            match &mut val {
                JsonValue::Array(arr) => stack.append(arr),
                JsonValue::Object(map) => {
                    let owned = std::mem::take(map);
                    stack.extend(owned.into_values());
                }
                _ => {}
            }
        }
    }
}

/// If one value is `JsonValue::Bool` and the other is a numeric scalar, return the pair with the
/// `Bool` converted to `JsonValue::Int(1)` / `JsonValue::Int(0)`. Otherwise return `None`.
#[inline]
pub fn bool_as_number(a: &JsonValue, b: &JsonValue) -> Option<(JsonValue, JsonValue)> {
    let is_num = |v: &JsonValue| {
        #[cfg(feature = "full")]
        {
            matches!(v, JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Float(_))
        }
        #[cfg(not(feature = "full"))]
        {
            matches!(v, JsonValue::Int(_) | JsonValue::Float(_))
        }
    };
    match (a, b) {
        (JsonValue::Bool(v), other) if is_num(other) => {
            Some((JsonValue::Int(i64::from(*v)), other.clone()))
        }
        (other, JsonValue::Bool(v)) if is_num(other) => {
            Some((other.clone(), JsonValue::Int(i64::from(*v))))
        }
        _ => None,
    }
}

impl Clone for JsonValue {
    fn clone(&self) -> Self {
        match self {
            JsonValue::Null => return JsonValue::Null,
            JsonValue::Bool(b) => return JsonValue::Bool(*b),
            JsonValue::Int(i) => return JsonValue::Int(*i),
            #[cfg(feature = "full")]
            JsonValue::UInt(u) => return JsonValue::UInt(*u),
            JsonValue::Float(f) => return JsonValue::Float(*f),
            JsonValue::String(s) => return JsonValue::String(s.clone()),
            JsonValue::Array(a) if a.is_empty() => return JsonValue::Array(Vec::new()),
            JsonValue::Object(m) if m.is_empty() => return JsonValue::Object(BTreeMap::new()),
            _ => {}
        }
        enum Frame<'a> {
            Arr {
                iter: std::slice::Iter<'a, JsonValue>,
                out: Vec<JsonValue>,
            },
            Obj {
                iter: std::collections::btree_map::Iter<'a, String, JsonValue>,
                out: BTreeMap<String, JsonValue>,
                pending_key: Option<&'a str>,
            },
        }
        let mut stack: Vec<Frame<'_>> = Vec::new();
        let mut cur: Option<&JsonValue> = Some(self);
        let mut completed: Option<JsonValue> = None;

        loop {
            if let Some(val) = cur.take() {
                match val {
                    JsonValue::Null => completed = Some(JsonValue::Null),
                    JsonValue::Bool(b) => completed = Some(JsonValue::Bool(*b)),
                    JsonValue::Int(i) => completed = Some(JsonValue::Int(*i)),
                    #[cfg(feature = "full")]
                    JsonValue::UInt(u) => completed = Some(JsonValue::UInt(*u)),
                    JsonValue::Float(f) => completed = Some(JsonValue::Float(*f)),
                    JsonValue::String(s) => completed = Some(JsonValue::String(s.clone())),
                    JsonValue::Array(a) if a.is_empty() => {
                        completed = Some(JsonValue::Array(Vec::new()));
                    }
                    JsonValue::Object(m) if m.is_empty() => {
                        completed = Some(JsonValue::Object(BTreeMap::new()));
                    }
                    JsonValue::Array(a) => {
                        stack.push(Frame::Arr {
                            iter: a.iter(),
                            out: Vec::with_capacity(a.len()),
                        });
                    }
                    JsonValue::Object(m) => {
                        stack.push(Frame::Obj {
                            iter: m.iter(),
                            out: BTreeMap::new(),
                            pending_key: None,
                        });
                    }
                }
            }

            if let Some(done) = completed.take() {
                match stack.last_mut() {
                    None => return done,
                    Some(Frame::Arr { out, .. }) => out.push(done),
                    Some(Frame::Obj {
                        out, pending_key, ..
                    }) => {
                        if let Some(k) = pending_key.take() {
                            out.insert(k.to_string(), done);
                        }
                    }
                }
            }

            match stack.last_mut() {
                None => unreachable!("JsonValue::clone stack emptied without result"),
                Some(Frame::Arr { iter, .. }) => {
                    if let Some(next_v) = iter.next() {
                        cur = Some(next_v);
                    } else if let Some(Frame::Arr { out, .. }) = stack.pop() {
                        completed = Some(JsonValue::Array(out));
                    }
                }
                Some(Frame::Obj {
                    iter, pending_key, ..
                }) => {
                    if let Some((k, next_v)) = iter.next() {
                        *pending_key = Some(k.as_str());
                        cur = Some(next_v);
                    } else if let Some(Frame::Obj { out, .. }) = stack.pop() {
                        completed = Some(JsonValue::Object(out));
                    }
                }
            }
        }
    }
}

impl PartialEq for JsonValue {
    fn eq(&self, other: &Self) -> bool {
        let mut stack: Vec<(&JsonValue, &JsonValue)> = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            match (a, b) {
                (JsonValue::Null, JsonValue::Null) => {}
                (JsonValue::Bool(x), JsonValue::Bool(y)) if x == y => {}
                (JsonValue::Int(x), JsonValue::Int(y)) if x == y => {}
                #[cfg(feature = "full")]
                (JsonValue::UInt(x), JsonValue::UInt(y)) if x == y => {}
                (JsonValue::Float(x), JsonValue::Float(y)) if x == y => {}
                (JsonValue::String(x), JsonValue::String(y)) if x == y => {}
                (JsonValue::Array(x), JsonValue::Array(y)) => {
                    if x.len() != y.len() {
                        return false;
                    }
                    for (xi, yi) in x.iter().zip(y.iter()) {
                        stack.push((xi, yi));
                    }
                }
                (JsonValue::Object(x), JsonValue::Object(y)) => {
                    if x.len() != y.len() {
                        return false;
                    }
                    for ((xk, xv), (yk, yv)) in x.iter().zip(y.iter()) {
                        if xk != yk {
                            return false;
                        }
                        stack.push((xv, yv));
                    }
                }
                _ => return false,
            }
        }
        true
    }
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
    /// Construct a canonical numeric JSON value from `u64`: values `<= i64::MAX` use
    /// [`JsonValue::Int`] and values `> i64::MAX` use [`JsonValue::UInt`].
    #[cfg(feature = "full")]
    #[inline]
    pub fn from_u64(u: u64) -> Self {
        if u <= i64::MAX as u64 {
            JsonValue::Int(u as i64)
        } else {
            JsonValue::UInt(u)
        }
    }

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
            #[cfg(feature = "full")]
            JsonValue::UInt(u) => i64::try_from(*u).ok(),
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
            #[cfg(feature = "full")]
            JsonValue::UInt(u) => Some(*u),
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
            #[cfg(feature = "full")]
            JsonValue::UInt(u) => Some(*u as f64),
            JsonValue::String(s) => super::float::parse_f64(s),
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
        self.walk_json_path(strip_json_path_root(path))
    }

    /// [`Self::json_path`] for a path whose root prefix (`$.`) is already removed.
    fn walk_json_path(&self, trimmed: &str) -> Option<&JsonValue> {
        let mut curr = self;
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
                #[cfg(feature = "full")]
                JsonValue::UInt(u) => out.push((prefix.to_string(), u.to_string())),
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

    /// Deterministic compact internal JSON string that preserves exact IEEE-754 64-bit
    /// representations of non-finite floats (`+inf`, `-inf`, `NaN` with payloads) via a
    /// valid RFC-8259 tagged object, decoded back by [`parse_internal`].
    /// For finite values containing no `\0__tdb_`-prefixed keys, output is byte-for-byte
    /// identical to [`Self::to_canonical_string`].
    #[cfg(feature = "full")]
    pub fn to_internal_string(&self) -> String {
        let mut out = String::new();
        self.write_compact_internal(&mut out);
        out
    }

    /// Self-delimited internal storage string paired with [`parse_tagged_internal`].
    /// When [`Self::needs_internal_encoding`] is `true` (the value contains a non-finite float
    /// or a `\0__tdb_`-prefixed object key), emits [`INTERNAL_STORAGE_PREFIX`] followed by
    /// [`Self::to_internal_string`]. Otherwise emits plain canonical RFC-8259 JSON
    /// ([`Self::to_canonical_string`]) with zero prefix, preserving byte-for-byte compatibility
    /// with pre-upgrade records.
    #[cfg(feature = "full")]
    pub fn to_tagged_internal_string(&self) -> String {
        if self.needs_internal_encoding() {
            let mut out = String::from(INTERNAL_STORAGE_PREFIX);
            self.write_compact_internal(&mut out);
            out
        } else {
            self.to_canonical_string()
        }
    }

    /// Deterministic compact text formatting for non-JSON text formats (e.g. ClickHouse
    /// `TabSeparated`) where non-finite floats inside arrays/maps render as `inf`/`-inf`/`nan`
    /// instead of JSON `null`. Identical to [`Self::to_canonical_string`] for all finite values.
    #[cfg(feature = "full")]
    pub fn to_tsv_string(&self) -> String {
        let mut out = String::new();
        self.write_compact_with_mode(&mut out, NonFiniteWriteMode::Text);
        out
    }

    /// Returns `true` if `self` contains any non-finite `JsonValue::Float` recursively.
    #[cfg(feature = "full")]
    pub fn contains_non_finite_float(&self) -> bool {
        match self {
            JsonValue::Float(f) => !f.is_finite(),
            JsonValue::Array(arr) => arr.iter().any(JsonValue::contains_non_finite_float),
            JsonValue::Object(map) => map.values().any(JsonValue::contains_non_finite_float),
            _ => false,
        }
    }

    /// Returns `true` if [`Self::to_internal_string`] differs from [`Self::to_canonical_string`]
    /// (i.e. `self` contains a non-finite `JsonValue::Float` or an object key starting with the
    /// reserved internal tag prefix `"\0__tdb_"`).
    #[cfg(feature = "full")]
    pub fn needs_internal_encoding(&self) -> bool {
        match self {
            JsonValue::Float(f) => !f.is_finite(),
            JsonValue::Array(arr) => arr.iter().any(JsonValue::needs_internal_encoding),
            JsonValue::Object(map) => map
                .iter()
                .any(|(k, v)| k.starts_with(INTERNAL_KEY_PREFIX) || v.needs_internal_encoding()),
            _ => false,
        }
    }

    /// Recursively replace every non-finite IEEE-754 float (`NaN`, `+inf`, `-inf`) with
    /// `JsonValue::Null`, matching canonical RFC-8259 JSON serialization.
    #[cfg(feature = "full")]
    pub fn canonicalize_non_finite_in_place(&mut self) {
        let mut stack: Vec<&mut JsonValue> = vec![self];
        while let Some(val) = stack.pop() {
            match val {
                JsonValue::Float(f) if !f.is_finite() => *val = JsonValue::Null,
                JsonValue::Array(arr) => {
                    for v in arr.iter_mut() {
                        stack.push(v);
                    }
                }
                JsonValue::Object(map) => {
                    for v in map.values_mut() {
                        stack.push(v);
                    }
                }
                _ => {}
            }
        }
    }

    /// Pretty-printed JSON string.
    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    #[cfg(feature = "full")]
    pub(crate) fn write_compact(&self, out: &mut String) {
        self.write_compact_with_mode(out, NonFiniteWriteMode::JsonNull);
    }

    #[cfg(not(feature = "full"))]
    pub(crate) fn write_compact(&self, out: &mut String) {
        enum Frame<'a> {
            Val(&'a JsonValue),
            Arr {
                iter: std::slice::Iter<'a, JsonValue>,
                first: bool,
            },
            Obj {
                iter: std::collections::btree_map::Iter<'a, String, JsonValue>,
                first: bool,
            },
        }
        let mut stack = vec![Frame::Val(self)];
        while let Some(top) = stack.last_mut() {
            match top {
                Frame::Val(v) => {
                    let v = *v;
                    stack.pop();
                    match v {
                        JsonValue::Null => out.push_str("null"),
                        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
                        JsonValue::Int(i) => push_i64(out, *i),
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
                            stack.push(Frame::Arr {
                                iter: arr.iter(),
                                first: true,
                            });
                        }
                        JsonValue::Object(map) => {
                            out.push('{');
                            stack.push(Frame::Obj {
                                iter: map.iter(),
                                first: true,
                            });
                        }
                    }
                }
                Frame::Arr { iter, first } => {
                    if let Some(item) = iter.next() {
                        if !*first {
                            out.push(',');
                        }
                        *first = false;
                        stack.push(Frame::Val(item));
                    } else {
                        out.push(']');
                        stack.pop();
                    }
                }
                Frame::Obj { iter, first } => {
                    if let Some((k, v)) = iter.next() {
                        if !*first {
                            out.push(',');
                        }
                        *first = false;
                        write_escaped_str(k, out);
                        out.push(':');
                        stack.push(Frame::Val(v));
                    } else {
                        out.push('}');
                        stack.pop();
                    }
                }
            }
        }
    }

    #[cfg(feature = "full")]
    pub(crate) fn write_compact_internal(&self, out: &mut String) {
        self.write_compact_with_mode(out, NonFiniteWriteMode::InternalBits);
    }

    #[cfg(feature = "full")]
    fn write_compact_with_mode(&self, out: &mut String, mode: NonFiniteWriteMode) {
        let _ = self.write_compact_checked(out, mode, &mut |_| Some(()));
    }

    /// Send canonical JSON to a fallible consumer in small, UTF-8 aligned pieces.
    /// Only the current piece is buffered, including while escaping a single long key or value.
    #[cfg(feature = "full")]
    pub(crate) fn write_canonical_chunks(
        &self,
        mut emit: impl FnMut(&str) -> Option<()>,
    ) -> Option<()> {
        const CHUNK: usize = 4096;
        let mut buf = String::new();
        self.write_compact_checked(&mut buf, NonFiniteWriteMode::JsonNull, &mut |part| {
            if part.len() >= CHUNK {
                emit(part)?;
                part.clear();
            }
            Some(())
        })?;
        emit(&buf)
    }

    #[cfg(feature = "full")]
    fn write_compact_checked(
        &self,
        out: &mut String,
        mode: NonFiniteWriteMode,
        checkpoint: &mut impl FnMut(&mut String) -> Option<()>,
    ) -> Option<()> {
        enum Frame<'a> {
            Val(&'a JsonValue),
            Arr {
                iter: std::slice::Iter<'a, JsonValue>,
                first: bool,
            },
            Obj {
                iter: std::collections::btree_map::Iter<'a, String, JsonValue>,
                first: bool,
            },
        }
        let mut stack = vec![Frame::Val(self)];
        while let Some(top) = stack.last_mut() {
            checkpoint(out)?;
            match top {
                Frame::Val(v) => {
                    let v = *v;
                    stack.pop();
                    match v {
                        JsonValue::Null => out.push_str("null"),
                        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
                        JsonValue::Int(i) => push_i64(out, *i),
                        JsonValue::UInt(u) => {
                            use std::fmt::Write as _;
                            let _ = write!(out, "{u}");
                        }
                        JsonValue::Float(f) => {
                            if f.is_finite() {
                                let s = f.to_string();
                                out.push_str(&s);
                                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                                    out.push_str(".0");
                                }
                            } else {
                                match mode {
                                    NonFiniteWriteMode::JsonNull => out.push_str("null"),
                                    NonFiniteWriteMode::InternalBits => {
                                        use std::fmt::Write as _;
                                        out.push_str("{\"\\u0000__tdb_f64_bits\":\"");
                                        let _ = write!(out, "{:016x}", f.to_bits());
                                        out.push_str("\"}");
                                    }
                                    NonFiniteWriteMode::Text => {
                                        if f.is_nan() {
                                            out.push_str("nan");
                                        } else if f.is_sign_negative() {
                                            out.push_str("-inf");
                                        } else {
                                            out.push_str("inf");
                                        }
                                    }
                                }
                            }
                        }
                        JsonValue::String(s) => write_escaped_str_checked(s, out, checkpoint)?,
                        JsonValue::Array(arr) => {
                            out.push('[');
                            stack.push(Frame::Arr {
                                iter: arr.iter(),
                                first: true,
                            });
                        }
                        JsonValue::Object(map) => {
                            out.push('{');
                            stack.push(Frame::Obj {
                                iter: map.iter(),
                                first: true,
                            });
                        }
                    }
                }
                Frame::Arr { iter, first } => {
                    if let Some(item) = iter.next() {
                        if !*first {
                            out.push(',');
                        }
                        *first = false;
                        stack.push(Frame::Val(item));
                    } else {
                        out.push(']');
                        stack.pop();
                    }
                }
                Frame::Obj { iter, first } => {
                    if let Some((k, v)) = iter.next() {
                        if !*first {
                            out.push(',');
                        }
                        *first = false;
                        if mode == NonFiniteWriteMode::InternalBits
                            && let Some(rest) = k.strip_prefix(INTERNAL_KEY_PREFIX)
                        {
                            let mut escaped_key = String::with_capacity(
                                INTERNAL_KEY_ESCAPE_PREFIX.len() + rest.len(),
                            );
                            escaped_key.push_str(INTERNAL_KEY_ESCAPE_PREFIX);
                            escaped_key.push_str(rest);
                            write_escaped_str(&escaped_key, out);
                        } else {
                            write_escaped_str_checked(k, out, checkpoint)?;
                        }
                        out.push(':');
                        stack.push(Frame::Val(v));
                    } else {
                        out.push('}');
                        stack.pop();
                    }
                }
            }
        }
        Some(())
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        enum Frame<'a> {
            Val(&'a JsonValue, usize),
            Arr {
                iter: std::slice::Iter<'a, JsonValue>,
                indent: usize,
                first: bool,
            },
            Obj {
                iter: std::collections::btree_map::Iter<'a, String, JsonValue>,
                indent: usize,
                first: bool,
            },
        }
        let mut stack = vec![Frame::Val(self, indent)];
        while let Some(top) = stack.last_mut() {
            match top {
                Frame::Val(v, ind) => {
                    let (v, ind) = (*v, *ind);
                    stack.pop();
                    match v {
                        JsonValue::Array(arr) if !arr.is_empty() => {
                            out.push_str("[\n");
                            stack.push(Frame::Arr {
                                iter: arr.iter(),
                                indent: ind,
                                first: true,
                            });
                        }
                        JsonValue::Object(map) if !map.is_empty() => {
                            out.push_str("{\n");
                            stack.push(Frame::Obj {
                                iter: map.iter(),
                                indent: ind,
                                first: true,
                            });
                        }
                        _ => v.write_compact(out),
                    }
                }
                Frame::Arr {
                    iter,
                    indent,
                    first,
                } => {
                    let ind = *indent;
                    if let Some(item) = iter.next() {
                        if !*first {
                            out.push_str(",\n");
                        }
                        *first = false;
                        for _ in 0..ind + 2 {
                            out.push(' ');
                        }
                        stack.push(Frame::Val(item, ind + 2));
                    } else {
                        out.push('\n');
                        for _ in 0..ind {
                            out.push(' ');
                        }
                        out.push(']');
                        stack.pop();
                    }
                }
                Frame::Obj {
                    iter,
                    indent,
                    first,
                } => {
                    let ind = *indent;
                    if let Some((k, v)) = iter.next() {
                        if !*first {
                            out.push_str(",\n");
                        }
                        *first = false;
                        for _ in 0..ind + 2 {
                            out.push(' ');
                        }
                        write_escaped_str(k, out);
                        out.push_str(": ");
                        stack.push(Frame::Val(v, ind + 2));
                    } else {
                        out.push('\n');
                        for _ in 0..ind {
                            out.push(' ');
                        }
                        out.push('}');
                        stack.pop();
                    }
                }
            }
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
                let tag: String = if f.is_nan() {
                    if f.to_bits() == f64::NAN.to_bits() {
                        "NaN".into()
                    } else {
                        format!("NaN:{:016x}", f.to_bits())
                    }
                } else if *f == f64::INFINITY {
                    "Infinity".into()
                } else {
                    "-Infinity".into()
                };
                out.push(JsonValue::Array(vec![
                    JsonValue::Array(path.clone()),
                    JsonValue::String(tag),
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
    'entries: for entry in entries {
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
            other => {
                if let Some(hex) = other.strip_prefix("NaN:")
                    && hex.len() == 16
                    && let Ok(bits) = u64::from_str_radix(hex, 16)
                {
                    let parsed = f64::from_bits(bits);
                    if parsed.is_nan() {
                        parsed
                    } else {
                        continue;
                    }
                } else {
                    continue;
                }
            }
        };
        let mut cur = &mut *root;
        for step in path {
            match (cur, step) {
                (JsonValue::Object(map), JsonValue::String(k)) => {
                    if let Some(next) = map.get_mut(k) {
                        cur = next;
                    } else {
                        continue 'entries;
                    }
                }
                (JsonValue::Array(arr), JsonValue::Int(idx)) if *idx >= 0 => {
                    if let Some(next) = arr.get_mut(*idx as usize) {
                        cur = next;
                    } else {
                        continue 'entries;
                    }
                }
                _ => {
                    continue 'entries;
                }
            }
        }
        if !matches!(cur, JsonValue::Float(existing) if !existing.is_finite()) {
            *cur = JsonValue::Float(f);
        }
    }
}

/// Estimate payload size for batch limits without serializing nested values.
#[cfg(feature = "full")]
pub(crate) fn estimate_json_value_bytes(v: &JsonValue) -> usize {
    match v {
        JsonValue::Null | JsonValue::Bool(_) => 4,
        JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Float(_) => 10,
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
    let _ = write_escaped_str_checked(s, out, &mut |_| Some(()));
}

fn write_escaped_str_checked(
    s: &str,
    out: &mut String,
    checkpoint: &mut impl FnMut(&mut String) -> Option<()>,
) -> Option<()> {
    out.push('"');
    for ch in s.chars() {
        checkpoint(out)?;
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
    Some(())
}

#[inline(never)]
fn push_i64(out: &mut String, n: i64) {
    if n < 0 {
        out.push('-');
    }
    let mut v = n.unsigned_abs();
    if v == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = 20usize;
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    for &b in &buf[i..] {
        out.push(b as char);
    }
}

#[inline(never)]
fn json_err(msg: &'static str) -> DbError {
    DbError::Json(msg.into())
}

/// Parse a JSON string into `JsonValue`.
pub fn parse(input: &str) -> Result<JsonValue> {
    #[cfg(feature = "full")]
    {
        parse_with_mode(input, false, None, false)
    }
    #[cfg(not(feature = "full"))]
    {
        parse_with_mode(input)
    }
}

/// Parse a JSON string into `JsonValue`, preserving bare unsigned 64-bit integers above
/// `i64::MAX` (up to `u64::MAX`) as exact decimal `JsonValue::String` values instead of rounding
/// them through lossy IEEE-754 `f64`.
#[cfg(feature = "full")]
pub fn parse_preserving_large_u64(input: &str) -> Result<JsonValue> {
    parse_with_mode(input, true, None, false)
}

/// Parse a top-level JSON object string into `JsonValue`, preserving bare unsigned 64-bit
/// integers in `(i64::MAX, u64::MAX]` as exact decimal `JsonValue::String` values ONLY for
/// top-level fields whose lowercased key is present in `u64_columns` (leaving sibling `Json`,
/// `Dynamic`, `Variant`, and other columns parsed with standard JSON number semantics).
#[cfg(feature = "full")]
pub fn parse_preserving_large_u64_for_columns(
    input: &str,
    u64_columns: &std::collections::HashSet<String>,
) -> Result<JsonValue> {
    let cols = if u64_columns.is_empty() {
        None
    } else {
        Some(u64_columns)
    };
    parse_with_mode(input, false, cols, false)
}

/// Parse an internal JSON string produced by [`JsonValue::to_internal_string`], decoding
/// exact IEEE-754 non-finite float bit tags (`\u0000__tdb_f64_bits`) and unescaping
/// `\u0000__tdb_esc_*` keys.
///
/// Callers MUST gate calls on an explicit format marker or replicated feature/apply-level gate
/// so pre-upgrade canonical JSON records containing literal `\0__tdb_f64_bits` or
/// `\0__tdb_esc_*` keys are never reinterpreted. For self-delimited storage payloads, use
/// [`parse_tagged_internal`] paired with [`JsonValue::to_tagged_internal_string`].
#[cfg(feature = "full")]
pub fn parse_internal(input: &str) -> Result<JsonValue> {
    parse_with_mode(input, false, None, true)
}

/// Parse a storage JSON string produced by [`JsonValue::to_tagged_internal_string`] or a
/// pre-upgrade canonical JSON record. Sentinel float decoding and key unescaping run ONLY when
/// `input` starts with the explicit per-record [`INTERNAL_STORAGE_PREFIX`] marker; any record
/// without that marker (including every pre-upgrade record on disk) is parsed strictly as plain
/// canonical RFC-8259 JSON via [`parse`].
#[cfg(feature = "full")]
pub fn parse_tagged_internal(input: &str) -> Result<JsonValue> {
    if let Some(rest) = input.strip_prefix(INTERNAL_STORAGE_PREFIX) {
        parse_with_mode(rest, false, None, true)
    } else {
        parse_with_mode(input, false, None, false)
    }
}

/// Parse RFC-8259 JSON with a caller-specified maximum container nesting depth.
///
/// Only compiled under the `full` feature so edge/WASM builds keep the fixed 128-level parser
/// with zero binary-size overhead.
#[cfg(feature = "full")]
pub(crate) fn parse_with_depth_limit(input: &str, max_depth: usize) -> Result<JsonValue> {
    parse_with_mode_and_depth(input, false, None, false, max_depth)
}

fn parse_with_mode(
    input: &str,
    #[cfg(feature = "full")] preserve_large_u64: bool,
    #[cfg(feature = "full")] preserve_u64_columns: Option<&std::collections::HashSet<String>>,
    #[cfg(feature = "full")] decode_internal_floats: bool,
) -> Result<JsonValue> {
    #[cfg(feature = "full")]
    {
        parse_with_mode_and_depth(
            input,
            preserve_large_u64,
            preserve_u64_columns,
            decode_internal_floats,
            128,
        )
    }
    #[cfg(not(feature = "full"))]
    {
        run_parser(Parser {
            src: input,
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        })
    }
}

#[cfg(feature = "full")]
fn parse_with_mode_and_depth(
    input: &str,
    preserve_large_u64: bool,
    preserve_u64_columns: Option<&std::collections::HashSet<String>>,
    decode_internal_floats: bool,
    max_depth: usize,
) -> Result<JsonValue> {
    run_parser(Parser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
        max_depth,
        preserve_large_u64,
        preserve_u64_columns,
        decode_internal_floats,
    })
}

fn run_parser(mut parser: Parser<'_>) -> Result<JsonValue> {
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
    #[cfg(feature = "full")]
    max_depth: usize,
    #[cfg(feature = "full")]
    preserve_large_u64: bool,
    #[cfg(feature = "full")]
    preserve_u64_columns: Option<&'a std::collections::HashSet<String>>,
    #[cfg(feature = "full")]
    decode_internal_floats: bool,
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
        #[cfg(feature = "full")]
        let max_depth = self.max_depth;
        #[cfg(not(feature = "full"))]
        let max_depth = 128;
        if self.depth > max_depth {
            return Err(json_err("maximum nesting depth exceeded"));
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| json_err("unexpected EOF"))?;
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
            return Err(json_err("expected '\"'"));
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
            return Err(json_err("unterminated string"));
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
                return Err(json_err("unterminated string"));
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
                return Err(json_err("unterminated escape"));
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
                    let ch = if (0xD800..=0xDBFF).contains(&cp) {
                        if self.pos + 6 <= len
                            && bytes[self.pos] == b'\\'
                            && bytes[self.pos + 1] == b'u'
                        {
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if (0xDC00..=0xDFFF).contains(&low) {
                                let combined = 0x10000
                                    + (((cp as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                char::from_u32(combined)
                                    .ok_or_else(|| json_err("invalid surrogate pair"))?
                            } else {
                                return Err(json_err("unpaired UTF-16 high surrogate"));
                            }
                        } else {
                            return Err(json_err("unpaired UTF-16 high surrogate"));
                        }
                    } else {
                        char::from_u32(cp as u32)
                            .ok_or_else(|| json_err("invalid unicode scalar"))?
                    };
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
            return Err(json_err("truncated \\uXXXX escape"));
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| json_err("invalid hex in \\uXXXX"))?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| json_err("invalid hex in \\uXXXX"))
    }

    fn parse_number(&mut self) -> Result<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while self.pos < self.bytes.len() {
            #[cfg(not(feature = "full"))]
            if self.pos.saturating_sub(start) >= super::float::MAX_JSON_NUMBER_BYTES
                && matches!(
                    self.bytes[self.pos],
                    b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'
                )
            {
                return Err(json_err("JSON number exceeds the maximum token length"));
            }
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
            .map_err(|_| json_err("invalid number"))?;
        if !is_float {
            if let Ok(i) = s.parse::<i64>() {
                return Ok(JsonValue::Int(i));
            }
            #[cfg(feature = "full")]
            {
                if self.preserve_large_u64
                    && !s.starts_with('-')
                    && s.parse::<u64>().is_ok()
                {
                    return Ok(JsonValue::String(s.to_string()));
                }
                if !crate::cluster::apply_level::legacy_uint64_literals_and_json_active()
                    && let Ok(u) = s.parse::<u64>()
                {
                    return Ok(JsonValue::from_u64(u));
                }
            }
        }
        let f = super::float::parse_f64(s).ok_or_else(|| {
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
            #[cfg(feature = "full")]
            let val = {
                let prev_preserve = self.preserve_large_u64;
                if self.depth == 1
                    && let Some(cols) = self.preserve_u64_columns
                {
                    self.preserve_large_u64 = cols.contains(&key.to_ascii_lowercase());
                }
                let val_res = self.parse_value();
                self.preserve_large_u64 = prev_preserve;
                val_res?
            };
            #[cfg(not(feature = "full"))]
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    #[cfg(feature = "full")]
                    if self.decode_internal_floats {
                        if map.len() == 1
                            && let Some(JsonValue::String(hex)) = map.get(INTERNAL_F64_BITS_KEY)
                            && hex.len() == 16
                            && let Ok(bits) = u64::from_str_radix(hex, 16)
                        {
                            let f = f64::from_bits(bits);
                            if !f.is_finite() {
                                return Ok(JsonValue::Float(f));
                            }
                        }
                        if map.keys().any(|k| k.starts_with(INTERNAL_KEY_ESCAPE_PREFIX)) {
                            let mut unescaped = BTreeMap::new();
                            for (k, v) in map {
                                if let Some(rest) = k.strip_prefix(INTERNAL_KEY_ESCAPE_PREFIX) {
                                    let mut orig =
                                        String::with_capacity(INTERNAL_KEY_PREFIX.len() + rest.len());
                                    orig.push_str(INTERNAL_KEY_PREFIX);
                                    orig.push_str(rest);
                                    unescaped.insert(orig, v);
                                } else {
                                    unescaped.insert(k, v);
                                }
                            }
                            return Ok(JsonValue::Object(unescaped));
                        }
                    }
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

    #[cfg(not(feature = "full"))]
    #[test]
    fn rejects_overlong_numeric_tokens() {
        let limit = crate::codec::float::MAX_JSON_NUMBER_BYTES;
        let longest = format!("1.{}", "0".repeat(limit - 2));
        assert_eq!(parse(&longest).unwrap(), JsonValue::Float(1.0));
        assert_eq!(JsonValue::String(longest.clone()).as_f64(), Some(1.0));
        let overlong = longest + "0";
        assert!(parse(&overlong).is_err());
        assert_eq!(JsonValue::String(overlong).as_f64(), None);
        assert!(parse(&format!("1{}", "0".repeat(limit))).is_err());
    }

    /// Each replica parses a replicated write again, so the server must keep accepting numbers of
    /// any length, with the value that the standard library gives them.
    #[cfg(feature = "full")]
    #[test]
    fn server_build_parses_long_numeric_tokens_like_the_standard_library() {
        for digits in ["0", "7", "1234567890"] {
            let fraction = digits.repeat(20_000 / digits.len());
            for text in [format!("1.{fraction}"), format!("-0.{fraction}"), format!("9.{fraction}e-7")]
            {
                let want = text.parse::<f64>().unwrap().to_bits();
                let JsonValue::Float(got) = parse(&text).unwrap() else {
                    panic!("a fractional token must parse to a float");
                };
                assert_eq!(got.to_bits(), want);
                let quoted = JsonValue::String(text).as_f64().unwrap();
                assert_eq!(quoted.to_bits(), want);
            }
        }
    }

    #[test]
    fn json_path_keeps_dollar_in_key() {
        let v = parse(r#"{"$a":1,"b":2,"$items":[7]}"#).unwrap();
        assert_eq!(v.json_path("$a"), Some(&JsonValue::Int(1)));
        assert_eq!(v.json_path("$b"), None);
        assert_eq!(v.json_path("$items[0]"), Some(&JsonValue::Int(7)));
        assert_eq!(v.json_path("$"), Some(&v));
        assert_eq!(v.json_path("$.b"), Some(&JsonValue::Int(2)));
        assert_eq!(v.json_path("b"), Some(&JsonValue::Int(2)));
        assert_eq!(v.json_path("$.$a"), Some(&JsonValue::Int(1)));
        assert_eq!(v.json_path("$.$items[0]"), Some(&JsonValue::Int(7)));
    }

    #[cfg(feature = "full")]
    #[test]
    fn json_path_in_map_matches_json_path_on_the_object() {
        let v = parse(
            r#"{"a":1,"":[7],"d.e":2,"n":{"x":{"y":[10,{"z":"deep"}]},"":5},"arr":[[1,2],{"k":3}],"$q":9,"s":"t","nul":null}"#,
        )
        .unwrap();
        let JsonValue::Object(map) = &v else {
            panic!("object expected");
        };
        for path in [
            "a", "missing", "d.e", "n", "n.x", "n.x.y", "n.x.y[0]", "n.x.y[1].z", "n.x.y.1.z",
            "n..x", ".a", "..a", "n.", "n.x.", "arr[0]", "arr[0][1]", "arr[1].k", "arr.0.1",
            "arr[9]", "arr[x]", "arr[0", "[0]", "[0].a", "$", "$.", "$.a", "$.n.x", "$q", "$.$q",
            "$[0]", "", " a ", ".", "..", "s.x", "s[0]", "nul", "nul.x", "a.b", "missing.x",
        ] {
            assert_eq!(
                json_path_in_map(map, path).as_deref(),
                v.json_path(path),
                "path {path:?}"
            );
        }
        assert!(matches!(
            json_path_in_map(map, "n.x.y[1].z"),
            Some(std::borrow::Cow::Borrowed(_))
        ));
    }

    #[cfg(feature = "full")]
    #[test]
    fn json_path_dollar_key_follows_apply_level() {
        use crate::cluster::apply_level::{
            ApplyLevelScope, LEVEL_DOTTED_ATTR_ROW_PATH, with_worker_legacy_dotted_attr_row_path,
        };

        let v = parse(r#"{"$a":1,"b":2,"$items":[7]}"#).unwrap();
        let assert_new = |label: &str| {
            assert_eq!(v.json_path("$a"), Some(&JsonValue::Int(1)), "{label}: $a");
            assert_eq!(v.json_path("$b"), None, "{label}: $b");
            assert_eq!(v.json_path("$items[0]"), Some(&JsonValue::Int(7)), "{label}: $items[0]");
            assert_eq!(v.json_path("$"), Some(&v), "{label}: $");
            assert_eq!(v.json_path("$.b"), Some(&JsonValue::Int(2)), "{label}: $.b");
            assert_eq!(v.json_path("b"), Some(&JsonValue::Int(2)), "{label}: b");
            assert_eq!(v.json_path("$.$a"), Some(&JsonValue::Int(1)), "{label}: $.$a");
        };
        let assert_legacy = |label: &str| {
            assert_eq!(v.json_path("$a"), None, "{label}: $a");
            assert_eq!(v.json_path("$b"), Some(&JsonValue::Int(2)), "{label}: $b");
            assert_eq!(v.json_path("$items[0]"), None, "{label}: $items[0]");
            assert_eq!(v.json_path("$"), Some(&v), "{label}: $");
            assert_eq!(v.json_path("$.b"), Some(&JsonValue::Int(2)), "{label}: $.b");
            assert_eq!(v.json_path("b"), Some(&JsonValue::Int(2)), "{label}: b");
            assert_eq!(v.json_path("$.$a"), Some(&JsonValue::Int(1)), "{label}: $.$a");
        };

        assert_new("direct");
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 800, || {
            assert_legacy("unstamped");
        });
        for level in [1u32, LEVEL_DOTTED_ATTR_ROW_PATH - 1] {
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 800 + u64::from(level), || {
                let _lvl = ApplyLevelScope::enter(level);
                assert_legacy(&format!("level_{level}"));
            });
        }
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 803, || {
            let _lvl = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH);
            assert_new("level_3");
            with_worker_legacy_dotted_attr_row_path(true, || {
                assert_legacy("level_3_worker_legacy");
            });
            assert_new("level_3_after_worker_restore");
        });
        with_worker_legacy_dotted_attr_row_path(true, || {
            assert_legacy("direct_worker_legacy");
        });
        assert_new("direct_after_worker_restore");
    }

    #[cfg(feature = "full")]
    #[test]
    fn test_internal_json_preserves_non_finite_ieee_bits() {
        let nan_payload_pos = f64::from_bits(0x7ff8_0000_0000_1234);
        let nan_payload_neg = f64::from_bits(0xfff8_0000_0000_5678);
        let mut obj = BTreeMap::new();
        obj.insert("pos_inf".into(), JsonValue::Float(f64::INFINITY));
        obj.insert("neg_inf".into(), JsonValue::Float(f64::NEG_INFINITY));
        obj.insert("nan".into(), JsonValue::Float(f64::NAN));
        obj.insert("nan_p".into(), JsonValue::Float(nan_payload_pos));
        obj.insert("nan_n".into(), JsonValue::Float(nan_payload_neg));
        obj.insert("neg_zero".into(), JsonValue::Float(-0.0));
        obj.insert("finite".into(), JsonValue::Float(3.25));
        obj.insert(
            "arr".into(),
            JsonValue::Array(vec![
                JsonValue::Float(f64::INFINITY),
                JsonValue::Float(f64::NEG_INFINITY),
                JsonValue::Float(nan_payload_pos),
                JsonValue::Null,
            ]),
        );
        let val = JsonValue::Object(obj);

        // External RFC-8259 canonical JSON still emits null for non-finite floats.
        let ext = val.to_canonical_string();
        let ext_parsed = parse(&ext).unwrap();
        assert_eq!(ext_parsed.get("pos_inf"), Some(&JsonValue::Null));
        assert_eq!(ext_parsed.get("neg_inf"), Some(&JsonValue::Null));
        assert_eq!(ext_parsed.get("nan"), Some(&JsonValue::Null));

        // Internal lossless JSON is valid RFC-8259 JSON and preserves exact 64-bit IEEE patterns.
        let internal = val.to_internal_string();
        assert!(parse(&internal).is_ok(), "internal encoding must be valid RFC-8259 JSON");
        let rt = parse_internal(&internal).unwrap();
        let bits = |k: &str| match rt.get(k) {
            Some(JsonValue::Float(f)) => f.to_bits(),
            other => panic!("expected float for {k}, got {other:?}"),
        };
        assert_eq!(bits("pos_inf"), f64::INFINITY.to_bits());
        assert_eq!(bits("neg_inf"), f64::NEG_INFINITY.to_bits());
        assert_eq!(bits("nan"), f64::NAN.to_bits());
        assert_eq!(bits("nan_p"), nan_payload_pos.to_bits());
        assert_eq!(bits("nan_n"), nan_payload_neg.to_bits());
        assert_eq!(bits("neg_zero"), (-0.0f64).to_bits());
        assert_eq!(bits("finite"), 3.25f64.to_bits());

        let arr = rt.get("arr").and_then(|v| v.as_array()).unwrap();
        assert_eq!(arr.len(), 4);
        assert_eq!(arr[0].as_f64().unwrap().to_bits(), f64::INFINITY.to_bits());
        assert_eq!(arr[1].as_f64().unwrap().to_bits(), f64::NEG_INFINITY.to_bits());
        assert_eq!(arr[2].as_f64().unwrap().to_bits(), nan_payload_pos.to_bits());
        assert_eq!(arr[3], JsonValue::Null);

        assert_eq!(format_f64_shortest(f64::INFINITY), "inf");
        assert_eq!(format_f64_shortest(f64::NEG_INFINITY), "-inf");
        assert_eq!(format_f64_shortest(f64::NAN), "nan");
        assert_eq!(format_f64_shortest(-f64::NAN), "nan");

        // User JSON object carrying the exact internal sentinel key (or escape key) MUST
        // round-trip verbatim as JsonValue::Object and NEVER forge a non-finite float!
        let mut forge = BTreeMap::new();
        forge.insert(
            INTERNAL_F64_BITS_KEY.to_string(),
            JsonValue::String("7ff0000000000000".into()),
        );
        let forge_val = JsonValue::Object(forge);
        let forge_encoded = forge_val.to_internal_string();
        assert_eq!(
            parse_internal(&forge_encoded).unwrap(),
            forge_val,
            "user object with sentinel key must round-trip verbatim and never morph into Float"
        );

        let mut esc_collision = BTreeMap::new();
        esc_collision.insert(
            format!("{INTERNAL_KEY_ESCAPE_PREFIX}f64_bits"),
            JsonValue::String("7ff8000000000000".into()),
        );
        let esc_val = JsonValue::Object(esc_collision);
        assert_eq!(
            parse_internal(&esc_val.to_internal_string()).unwrap(),
            esc_val,
            "user object with escape-prefixed key must round-trip verbatim"
        );
    }
}
