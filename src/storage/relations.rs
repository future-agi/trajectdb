//! Relational User Tables (`CREATE TABLE`, `INSERT`, `UPDATE`, `DELETE`, `ALTER TABLE`),
//! ACID Transaction Buffer (`BEGIN`, `SAVEPOINT`, `ROLLBACK`, `COMMIT`),
//! User-Defined Secondary Skipping Indexes (`BLOOM` / `MINMAX` / `HASH`),
//! and Postgres-style Table Statistics (`ANALYZE` -> `table_stats`).

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;

#[derive(Debug, Clone, PartialEq)]
pub struct ColumnDef {
    pub name: String,
    pub col_type: String, // INT, FLOAT, TEXT, BOOL, JSON
    pub primary_key: bool,
    pub not_null: bool,
}

impl ColumnDef {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("type".into(), JsonValue::String(self.col_type.clone()));
        m.insert("primary_key".into(), JsonValue::Bool(self.primary_key));
        m.insert("not_null".into(), JsonValue::Bool(self.not_null));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            name: v
                .get("name")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::InvalidArgument("column missing name".into()))?
                .to_string(),
            col_type: v
                .get("type")
                .and_then(|x| x.as_str())
                .unwrap_or("TEXT")
                .to_string(),
            primary_key: v
                .get("primary_key")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            not_null: v
                .get("not_null")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
        })
    }
}

/// Persisted relational user table schema + rows (backed by EvalLsmStore + WAL).
#[derive(Debug, Clone)]
pub struct UserTable {
    pub name: String,
    pub columns: Vec<ColumnDef>,
    pub rows: Vec<BTreeMap<String, JsonValue>>,
    pub next_rowid: u64,
    pub created_ns: u64,
    pub updated_ns: u64,
}

impl UserTable {
    pub fn new(name: String, columns: Vec<ColumnDef>) -> Self {
        let now = now_unix_nanos();
        Self {
            name,
            columns,
            rows: Vec::new(),
            next_rowid: 1,
            created_ns: now,
            updated_ns: now,
        }
    }

    pub fn primary_key_col(&self) -> Option<&str> {
        self.columns
            .iter()
            .find(|c| c.primary_key)
            .map(|c| c.name.as_str())
    }

    pub fn validate_and_insert(&mut self, mut row: BTreeMap<String, JsonValue>) -> Result<()> {
        if relational_type_coercion_enabled() {
            for col in &self.columns {
                let raw = take_column_value(&mut row, &col.name).unwrap_or(JsonValue::Null);
                let coerced = coerce_relational_value(col, &raw, &self.name)?;
                row.insert(col.name.clone(), coerced);
            }
            for col in &self.columns {
                if col.primary_key {
                    let new_pk = row.get(&col.name).unwrap_or(&JsonValue::Null);
                    let dup = self.rows.iter().any(|existing| {
                        existing.get(&col.name).is_some_and(|ex_val| {
                            if pk_values_equal(ex_val, new_pk) {
                                return true;
                            }
                            let norm_ex = coerce_relational_value(col, ex_val, &self.name)
                                .unwrap_or_else(|_| ex_val.clone());
                            pk_values_equal(&norm_ex, new_pk)
                        })
                    });
                    if dup {
                        return Err(DbError::InvalidArgument(format!(
                            "UNIQUE / PRIMARY KEY constraint violated on '{}.{}' = {}",
                            self.name,
                            col.name,
                            format_relational_val_for_err(new_pk)
                        )));
                    }
                }
            }
        } else {
            for col in &self.columns {
                let val = row.get(&col.name).unwrap_or(&JsonValue::Null);
                if (col.not_null || col.primary_key) && matches!(val, JsonValue::Null) {
                    return Err(DbError::InvalidArgument(format!(
                        "NOT NULL / PRIMARY KEY constraint violated on '{}.{}'",
                        self.name, col.name
                    )));
                }
                if col.primary_key {
                    let dup = self
                        .rows
                        .iter()
                        .any(|existing| existing.get(&col.name) == Some(val));
                    if dup {
                        return Err(DbError::InvalidArgument(format!(
                            "UNIQUE / PRIMARY KEY constraint violated on '{}.{}' = {}",
                            self.name,
                            col.name,
                            val.to_canonical_string()
                        )));
                    }
                }
            }
            for col in &self.columns {
                row.entry(col.name.clone()).or_insert(JsonValue::Null);
            }
        }
        row.entry("_rowid".into())
            .or_insert_with(|| JsonValue::Int(self.next_rowid as i64));
        self.next_rowid += 1;
        self.rows.push(row);
        self.updated_ns = now_unix_nanos();
        Ok(())
    }

    pub fn validate_and_replace_rows(
        &mut self,
        mut next_rows: Vec<BTreeMap<String, JsonValue>>,
        modified_indices: &[usize],
        assigned_cols: &[&str],
    ) -> Result<()> {
        if relational_type_coercion_enabled() {
            // Only coerce columns explicitly assigned by the UPDATE so pre-existing legacy
            // values in untouched columns neither block the statement nor are silently rewritten.
            for &idx in modified_indices {
                if let Some(row) = next_rows.get_mut(idx) {
                    for col in &self.columns {
                        let is_assigned = assigned_cols
                            .iter()
                            .any(|assigned| assigned.eq_ignore_ascii_case(&col.name));
                        if !is_assigned {
                            continue;
                        }
                        let raw = take_column_value(row, &col.name).unwrap_or(JsonValue::Null);
                        let coerced = coerce_relational_value(col, &raw, &self.name)?;
                        row.insert(col.name.clone(), coerced);
                    }
                }
            }
            let modified_set: HashSet<usize> = modified_indices.iter().copied().collect();
            if !modified_set.is_empty() {
                for col in &self.columns {
                    if col.primary_key {
                        // Seed occupied keys from ALL unmodified rows AND ALL modified rows whose
                        // own normalized primary key is unchanged. That preserves updatability for
                        // pre-existing legacy duplicates while preventing any PK-changing row in a
                        // single- or multi-row UPDATE from colliding with a kept key.
                        let mut occupied_keys: HashSet<String> =
                            HashSet::with_capacity(next_rows.len());
                        let mut pk_changed: Vec<(String, String)> = Vec::new();
                        for (idx, row) in next_rows.iter().enumerate() {
                            let val = row.get(&col.name).unwrap_or(&JsonValue::Null);
                            let norm = coerce_relational_value(col, val, &self.name)
                                .unwrap_or_else(|_| val.clone());
                            let key = canonical_pk_key(&norm);
                            if !modified_set.contains(&idx) {
                                occupied_keys.insert(key);
                                continue;
                            }
                            let pk_unchanged = self.rows.get(idx).is_some_and(|old_row| {
                                let old_val = old_row.get(&col.name).unwrap_or(&JsonValue::Null);
                                let old_norm = coerce_relational_value(col, old_val, &self.name)
                                    .unwrap_or_else(|_| old_val.clone());
                                canonical_pk_key(&old_norm) == key
                            });
                            if pk_unchanged {
                                occupied_keys.insert(key);
                            } else {
                                pk_changed.push((key, format_relational_val_for_err(&norm)));
                            }
                        }
                        let mut claimed_new_keys: HashSet<String> =
                            HashSet::with_capacity(pk_changed.len());
                        for (key, display) in pk_changed {
                            if occupied_keys.contains(&key) || !claimed_new_keys.insert(key) {
                                return Err(DbError::InvalidArgument(format!(
                                    "UNIQUE / PRIMARY KEY constraint violated on '{}.{}' = {display}",
                                    self.name, col.name
                                )));
                            }
                        }
                    }
                }
            }
        }
        self.rows = next_rows;
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "columns".into(),
            JsonValue::Array(self.columns.iter().map(|c| c.to_json()).collect()),
        );
        let rows_val = JsonValue::Array(
            self.rows
                .iter()
                .map(|r| JsonValue::Object(r.clone()))
                .collect(),
        );
        if non_finite_float_encode_enabled() {
            let non_finite = json::collect_non_finite_floats(&rows_val);
            if !non_finite.is_empty() {
                m.insert("non_finite_floats".into(), JsonValue::Array(non_finite));
            }
        }
        m.insert("rows".into(), rows_val);
        m.insert("next_rowid".into(), JsonValue::Int(self.next_rowid as i64));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        m.insert("updated_ns".into(), JsonValue::Int(self.updated_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("user table missing name".into()))?
            .to_string();
        let mut columns = Vec::new();
        if let Some(arr) = v.get("columns").and_then(|x| x.as_array()) {
            for c in arr {
                columns.push(ColumnDef::from_json(c)?);
            }
        }
        let mut rows_val = v
            .get("rows")
            .cloned()
            .unwrap_or_else(|| JsonValue::Array(Vec::new()));
        if let Some(nf) = v.get("non_finite_floats").and_then(|x| x.as_array()) {
            json::restore_non_finite_floats(&mut rows_val, nf);
        }
        let mut rows = Vec::new();
        if let JsonValue::Array(arr) = rows_val {
            for r in arr {
                if let JsonValue::Object(map) = r {
                    rows.push(map);
                }
            }
        }
        Ok(Self {
            name,
            columns,
            rows,
            next_rowid: v.get("next_rowid").and_then(|x| x.as_u64()).unwrap_or(1),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
            updated_ns: v
                .get("updated_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

pub(crate) fn relational_type_coercion_enabled() -> bool {
    !crate::cluster::apply_level::replicated_apply_below(
        crate::cluster::apply_level::LEVEL_RELATIONAL_TYPE_COERCION,
    )
}

fn non_finite_float_encode_enabled() -> bool {
    crate::cluster::apply_level::apply_semantics_at_least(
        crate::cluster::apply_level::LEVEL_RELATIONAL_TYPE_COERCION,
    )
}

fn canonical_pk_key(v: &JsonValue) -> String {
    match v {
        JsonValue::Float(f) => {
            if f.is_nan() {
                "float:NaN".into()
            } else if *f == f64::INFINITY {
                "float:+Infinity".into()
            } else if *f == f64::NEG_INFINITY {
                "float:-Infinity".into()
            } else if *f == 0.0 {
                "float:0.0".into()
            } else {
                format!("float:{f}")
            }
        }
        other => other.to_canonical_string(),
    }
}

fn pk_values_equal(a: &JsonValue, b: &JsonValue) -> bool {
    match (a, b) {
        (JsonValue::Float(fa), JsonValue::Float(fb)) => {
            (fa.is_nan() && fb.is_nan()) || fa == fb
        }
        _ => a == b,
    }
}

fn format_relational_val_for_err(v: &JsonValue) -> String {
    match v {
        JsonValue::Float(f) if f.is_nan() => "NaN".into(),
        JsonValue::Float(f) if *f == f64::INFINITY => "Infinity".into(),
        JsonValue::Float(f) if *f == f64::NEG_INFINITY => "-Infinity".into(),
        other => other.to_canonical_string(),
    }
}

fn take_column_value(row: &mut BTreeMap<String, JsonValue>, col_name: &str) -> Option<JsonValue> {
    if let Some(v) = row.remove(col_name) {
        return Some(v);
    }
    let matched_key = row
        .keys()
        .find(|k| k.eq_ignore_ascii_case(col_name))
        .cloned()?;
    row.remove(&matched_key)
}

fn strip_relational_type_wrapper<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let plen = prefix.len();
    if s.len() > plen + 1
        && s.is_char_boundary(plen)
        && s[..plen].eq_ignore_ascii_case(prefix)
        && s.as_bytes()[plen] == b'('
        && s.ends_with(')')
    {
        Some(&s[plen + 1..s.len() - 1])
    } else {
        None
    }
}

/// Coerce and validate a relational table cell value against its declared column type.
pub fn coerce_relational_value(
    col: &ColumnDef,
    val: &JsonValue,
    table_name: &str,
) -> Result<JsonValue> {
    if matches!(val, JsonValue::Null) {
        if col.not_null || col.primary_key {
            return Err(DbError::InvalidArgument(format!(
                "NOT NULL / PRIMARY KEY constraint violated on '{table_name}.{}'",
                col.name
            )));
        }
        return Ok(JsonValue::Null);
    }

    let mut ty = col.col_type.trim();
    loop {
        if let Some(inner) = strip_relational_type_wrapper(ty, "NULLABLE") {
            ty = inner.trim();
        } else if let Some(inner) = strip_relational_type_wrapper(ty, "LOWCARDINALITY") {
            ty = inner.trim();
        } else {
            break;
        }
    }
    let up = ty.to_ascii_uppercase();
    if up.ends_with("[]") {
        return Ok(val.clone());
    }
    let base = up.split('(').next().unwrap_or(&up).trim();
    match base {
        "TINYINT" => coerce_int_range(val, i8::MIN as i64, i8::MAX as i64, table_name, col),
        "SMALLINT" | "INT2" | "INT16" => {
            coerce_int_range(val, i16::MIN as i64, i16::MAX as i64, table_name, col)
        }
        "INT" | "INTEGER" | "INT4" | "INT32" => {
            coerce_int_range(val, i32::MIN as i64, i32::MAX as i64, table_name, col)
        }
        "BIGINT" | "INT8" | "INT64" => coerce_int_range(val, i64::MIN, i64::MAX, table_name, col),
        "UINT8" => coerce_int_range(val, 0, u8::MAX as i64, table_name, col),
        "UINT16" => coerce_int_range(val, 0, u16::MAX as i64, table_name, col),
        "UINT32" => coerce_int_range(val, 0, u32::MAX as i64, table_name, col),
        "UINT64" => coerce_int_range(val, 0, i64::MAX, table_name, col),
        "FLOAT" | "DOUBLE" | "DOUBLE PRECISION" | "REAL" | "FLOAT4" | "FLOAT8" | "FLOAT32"
        | "FLOAT64" => coerce_float_value(val, table_name, col),
        "NUMERIC" | "DECIMAL" => coerce_numeric_value(val, table_name, col),
        "BOOL" | "BOOLEAN" => coerce_bool_value(val, table_name, col),
        "TEXT" | "STRING" | "VARCHAR" | "CHAR" | "CHARACTER" | "CHARACTER VARYING" | "BPCHAR"
        | "FIXEDSTRING" => Ok(match val {
            JsonValue::String(s) => JsonValue::String(s.clone()),
            JsonValue::Int(i) => JsonValue::String(i.to_string()),
            JsonValue::Float(f) => JsonValue::String(format!("{f}")),
            JsonValue::Bool(b) => JsonValue::String(b.to_string()),
            other => JsonValue::String(other.to_canonical_string()),
        }),
        _ => Ok(val.clone()),
    }
}

fn coerce_int_range(
    val: &JsonValue,
    min: i64,
    max: i64,
    table_name: &str,
    col: &ColumnDef,
) -> Result<JsonValue> {
    match val {
        JsonValue::Int(i) => {
            if *i < min || *i > max {
                return Err(DbError::InvalidArgument(format!(
                    "value {i} out of range for column '{table_name}.{}' ({})",
                    col.name, col.col_type
                )));
            }
            Ok(JsonValue::Int(*i))
        }
        JsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(DbError::InvalidArgument(format!(
                    "invalid input syntax for type {} on column '{table_name}.{}'",
                    col.col_type, col.name
                )));
            }
            // Match PostgreSQL numeric-to-integer rounding (half away from zero).
            let rounded = f.round();
            if !rounded.is_finite()
                || rounded < (min as f64)
                || rounded >= 9_223_372_036_854_775_808.0
            {
                return Err(DbError::InvalidArgument(format!(
                    "value {f} out of range for column '{table_name}.{}' ({})",
                    col.name, col.col_type
                )));
            }
            let i = rounded as i64;
            if i < min || i > max {
                return Err(DbError::InvalidArgument(format!(
                    "value {f} out of range for column '{table_name}.{}' ({})",
                    col.name, col.col_type
                )));
            }
            Ok(JsonValue::Int(i))
        }
        JsonValue::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Err(DbError::InvalidArgument(format!(
                    "invalid input syntax for type {} on column '{table_name}.{}': '{s}'",
                    col.col_type, col.name
                )));
            }
            let parsed = t.parse::<i128>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid input syntax for type {} on column '{table_name}.{}': '{s}'",
                    col.col_type, col.name
                ))
            })?;
            if parsed < i128::from(min) || parsed > i128::from(max) {
                return Err(DbError::InvalidArgument(format!(
                    "value '{s}' out of range for column '{table_name}.{}' ({})",
                    col.name, col.col_type
                )));
            }
            Ok(JsonValue::Int(parsed as i64))
        }
        other => Err(DbError::InvalidArgument(format!(
            "invalid input syntax for type {} on column '{table_name}.{}': {}",
            col.col_type,
            col.name,
            other.to_canonical_string()
        ))),
    }
}

fn coerce_numeric_value(
    val: &JsonValue,
    table_name: &str,
    col: &ColumnDef,
) -> Result<JsonValue> {
    match val {
        JsonValue::Int(i) => Ok(JsonValue::Int(*i)),
        JsonValue::Float(f) => {
            if f.is_nan() {
                Ok(JsonValue::String("NaN".into()))
            } else if *f == f64::INFINITY {
                Ok(JsonValue::String("Infinity".into()))
            } else if *f == f64::NEG_INFINITY {
                Ok(JsonValue::String("-Infinity".into()))
            } else {
                Ok(JsonValue::Float(if *f == 0.0 { 0.0 } else { *f }))
            }
        }
        JsonValue::String(s) => {
            let t = s.trim();
            let lower = t.to_ascii_lowercase();
            if lower == "nan" {
                return Ok(JsonValue::String("NaN".into()));
            }
            if matches!(lower.as_str(), "inf" | "+inf" | "infinity" | "+infinity") {
                return Ok(JsonValue::String("Infinity".into()));
            }
            if matches!(lower.as_str(), "-inf" | "-infinity") {
                return Ok(JsonValue::String("-Infinity".into()));
            }
            let body = t.strip_prefix(['+', '-']).unwrap_or(t);
            let (mantissa, exp_ok) = match body.split_once(['e', 'E']) {
                Some((m, e)) => {
                    let e_body = e.strip_prefix(['+', '-']).unwrap_or(e);
                    (m, !e_body.is_empty() && e_body.bytes().all(|b| b.is_ascii_digit()))
                }
                None => (body, true),
            };
            let mant_ok = match mantissa.split_once('.') {
                Some((int_p, frac_p)) => {
                    (!int_p.is_empty() || !frac_p.is_empty())
                        && int_p.bytes().all(|b| b.is_ascii_digit())
                        && frac_p.bytes().all(|b| b.is_ascii_digit())
                }
                None => !mantissa.is_empty() && mantissa.bytes().all(|b| b.is_ascii_digit()),
            };
            if exp_ok && mant_ok {
                Ok(JsonValue::String(t.to_string()))
            } else {
                Err(DbError::InvalidArgument(format!(
                    "invalid input syntax for type {} on column '{table_name}.{}': '{s}'",
                    col.col_type, col.name
                )))
            }
        }
        other => Err(DbError::InvalidArgument(format!(
            "invalid input syntax for type {} on column '{table_name}.{}': {}",
            col.col_type,
            col.name,
            format_relational_val_for_err(other)
        ))),
    }
}

fn coerce_float_value(
    val: &JsonValue,
    table_name: &str,
    col: &ColumnDef,
) -> Result<JsonValue> {
    let f = match val {
        JsonValue::Float(f) => *f,
        JsonValue::Int(i) => *i as f64,
        JsonValue::String(s) => {
            let t = s.trim();
            match t.to_ascii_lowercase().as_str() {
                "nan" => f64::NAN,
                "inf" | "+inf" | "infinity" | "+infinity" => f64::INFINITY,
                "-inf" | "-infinity" => f64::NEG_INFINITY,
                _ => match t.parse::<f64>() {
                    Ok(f) => f,
                    Err(_) => {
                        return Err(DbError::InvalidArgument(format!(
                            "invalid input syntax for type {} on column '{table_name}.{}': '{s}'",
                            col.col_type, col.name
                        )));
                    }
                },
            }
        }
        other => {
            return Err(DbError::InvalidArgument(format!(
                "invalid input syntax for type {} on column '{table_name}.{}': {}",
                col.col_type,
                col.name,
                format_relational_val_for_err(other)
            )));
        }
    };
    if f.is_nan() {
        return Ok(JsonValue::Float(f64::NAN));
    }
    if f == f64::INFINITY {
        return Ok(JsonValue::Float(f64::INFINITY));
    }
    if f == f64::NEG_INFINITY {
        return Ok(JsonValue::Float(f64::NEG_INFINITY));
    }
    Ok(JsonValue::Float(if f == 0.0 { 0.0 } else { f }))
}

fn coerce_bool_value(
    val: &JsonValue,
    table_name: &str,
    col: &ColumnDef,
) -> Result<JsonValue> {
    match val {
        JsonValue::Bool(b) => Ok(JsonValue::Bool(*b)),
        JsonValue::Int(0) => Ok(JsonValue::Bool(false)),
        JsonValue::Int(1) => Ok(JsonValue::Bool(true)),
        JsonValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "t" | "1" | "yes" | "y" | "on" => Ok(JsonValue::Bool(true)),
            "false" | "f" | "0" | "no" | "n" | "off" => Ok(JsonValue::Bool(false)),
            _ => Err(DbError::InvalidArgument(format!(
                "invalid input syntax for type {} on column '{table_name}.{}': '{s}'",
                col.col_type, col.name
            ))),
        },
        other => Err(DbError::InvalidArgument(format!(
            "invalid input syntax for type {} on column '{table_name}.{}': {}",
            col.col_type,
            col.name,
            other.to_canonical_string()
        ))),
    }
}

/// User-defined secondary skipping / lookup index (`CREATE INDEX ... USING HASH|BLOOM|MINMAX`).
#[derive(Debug, Clone)]
pub struct SecondaryIndexDef {
    pub index_name: String,
    pub table_name: String,
    pub column_name: String,
    pub index_kind: String, // "HASH" | "BLOOM" | "MINMAX" | "NGRAM"
    pub created_ns: u64,
}

impl SecondaryIndexDef {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("index_name".into(), JsonValue::String(self.index_name.clone()));
        m.insert("table_name".into(), JsonValue::String(self.table_name.clone()));
        m.insert("column_name".into(), JsonValue::String(self.column_name.clone()));
        m.insert("index_kind".into(), JsonValue::String(self.index_kind.clone()));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            index_name: v
                .get("index_name")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::InvalidArgument("index missing index_name".into()))?
                .to_string(),
            table_name: v
                .get("table_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            column_name: v
                .get("column_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            index_kind: v
                .get("index_kind")
                .and_then(|x| x.as_str())
                .unwrap_or("HASH")
                .to_string(),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// Postgres `pg_stats`-style column statistics computed by `ANALYZE TABLE <table>`.
#[derive(Debug, Clone)]
pub struct ColumnStat {
    pub table_name: String,
    pub column_name: String,
    pub row_count: usize,
    pub null_count: usize,
    pub distinct_count: usize,
    pub min_val: String,
    pub max_val: String,
    pub analyzed_ns: u64,
}

impl ColumnStat {
    pub fn compute(table_name: &str, column_name: &str, values: &[&JsonValue]) -> Self {
        let mut null_count = 0usize;
        let mut distinct = HashSet::new();
        let mut min_s: Option<String> = None;
        let mut max_s: Option<String> = None;
        let mut min_n: Option<f64> = None;
        let mut max_n: Option<f64> = None;

        for &v in values {
            if matches!(v, JsonValue::Null) {
                null_count += 1;
                continue;
            }
            let s = match v {
                JsonValue::String(x) => x.clone(),
                JsonValue::Int(i) => i.to_string(),
                JsonValue::Float(f) => format!("{f:.6}"),
                JsonValue::Bool(b) => b.to_string(),
                other => other.to_canonical_string(),
            };
            distinct.insert(s.clone());
            if let Some(n) = v.as_f64() {
                min_n = Some(min_n.map_or(n, |cur| cur.min(n)));
                max_n = Some(max_n.map_or(n, |cur| cur.max(n)));
            } else {
                min_s = Some(match min_s {
                    Some(cur) if cur <= s => cur,
                    _ => s.clone(),
                });
                max_s = Some(match max_s {
                    Some(cur) if cur >= s => cur,
                    _ => s,
                });
            }
        }
        let min_val = min_n
            .map(|n| format!("{n:.4}"))
            .or(min_s)
            .unwrap_or_default();
        let max_val = max_n
            .map(|n| format!("{n:.4}"))
            .or(max_s)
            .unwrap_or_default();

        Self {
            table_name: table_name.to_string(),
            column_name: column_name.to_string(),
            row_count: values.len(),
            null_count,
            distinct_count: distinct.len(),
            min_val,
            max_val,
            analyzed_ns: now_unix_nanos(),
        }
    }
}

/// Active ACID Transaction state with snapshot copy-on-write isolation and `SAVEPOINT` stack.
#[derive(Debug, Clone)]
pub struct TransactionState {
    pub tx_id: u64,
    pub started_ns: u64,
    /// `true` when started with `BEGIN READ ONLY` / `START TRANSACTION READ ONLY` (rejects writes).
    pub read_only: bool,
    /// Snapshotted user tables mutated within this transaction (isolated until `COMMIT`).
    pub staged_tables: HashMap<String, Option<UserTable>>,
    /// Stack of `(savepoint_name, staged_tables_snapshot)` for `ROLLBACK TO SAVEPOINT`.
    pub savepoints: Vec<(String, HashMap<String, Option<UserTable>>)>,
}

impl TransactionState {
    pub fn new(tx_id: u64) -> Self {
        Self::new_with_mode(tx_id, false)
    }

    pub fn new_with_mode(tx_id: u64, read_only: bool) -> Self {
        Self {
            tx_id,
            started_ns: now_unix_nanos(),
            read_only,
            staged_tables: HashMap::new(),
            savepoints: Vec::new(),
        }
    }

    pub fn savepoint(&mut self, name: &str) {
        self.savepoints
            .push((name.to_ascii_lowercase(), self.staged_tables.clone()));
    }

    pub fn release_savepoint(&mut self, name: &str) -> Result<()> {
        let target = name.to_ascii_lowercase();
        if let Some(pos) = self.savepoints.iter().rposition(|(n, _)| n == &target) {
            self.savepoints.truncate(pos);
            Ok(())
        } else {
            Err(DbError::NotFound(format!("savepoint '{name}' not found")))
        }
    }

    pub fn rollback_to_savepoint(&mut self, name: &str) -> Result<()> {
        let target = name.to_ascii_lowercase();
        if let Some(pos) = self.savepoints.iter().rposition(|(n, _)| n == &target) {
            self.staged_tables = self.savepoints[pos].1.clone();
            self.savepoints.truncate(pos + 1);
            Ok(())
        } else {
            Err(DbError::NotFound(format!("savepoint '{name}' not found")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_user_table_constraints_and_tx_savepoint() {
        let mut tbl = UserTable::new(
            "agents".into(),
            vec![
                ColumnDef {
                    name: "id".into(),
                    col_type: "INT".into(),
                    primary_key: true,
                    not_null: true,
                },
                ColumnDef {
                    name: "name".into(),
                    col_type: "TEXT".into(),
                    primary_key: false,
                    not_null: true,
                },
            ],
        );
        let mut r1 = BTreeMap::new();
        r1.insert("id".into(), JsonValue::Int(1));
        r1.insert("name".into(), JsonValue::String("Alpha".into()));
        tbl.validate_and_insert(r1.clone()).unwrap();
        // Duplicate PK rejected!
        assert!(tbl.validate_and_insert(r1).is_err());

        let mut tx = TransactionState::new(1);
        tx.staged_tables.insert("agents".into(), Some(tbl.clone()));
        tx.savepoint("sp1");
        let mut r2 = BTreeMap::new();
        r2.insert("id".into(), JsonValue::Int(2));
        r2.insert("name".into(), JsonValue::String("Beta".into()));
        tx.staged_tables
            .get_mut("agents")
            .unwrap()
            .as_mut()
            .unwrap()
            .validate_and_insert(r2)
            .unwrap();
        assert_eq!(
            tx.staged_tables["agents"].as_ref().unwrap().rows.len(),
            2
        );
        tx.rollback_to_savepoint("sp1").unwrap();
        assert_eq!(
            tx.staged_tables["agents"].as_ref().unwrap().rows.len(),
            1
        );
    }

    #[test]
    fn relational_type_coercion_follows_the_entry_apply_level() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_RELATIONAL_TYPE_COERCION};

        let make_tbl = || {
            UserTable::new(
                "typed_rel".into(),
                vec![
                    ColumnDef {
                        name: "id".into(),
                        col_type: "INT".into(),
                        primary_key: true,
                        not_null: true,
                    },
                    ColumnDef {
                        name: "v".into(),
                        col_type: "INT".into(),
                        primary_key: false,
                        not_null: false,
                    },
                ],
            )
        };
        let row = |id: JsonValue, v: JsonValue| {
            let mut m = BTreeMap::new();
            m.insert("id".into(), id);
            m.insert("v".into(), v);
            m
        };

        // Direct statement: strict coercion, 1.5 -> 2 rounding, overflow rejected, normalized PK.
        let mut direct = make_tbl();
        direct.validate_and_insert(row(JsonValue::Int(1), JsonValue::Float(1.5))).unwrap();
        assert_eq!(direct.rows[0].get("v"), Some(&JsonValue::Int(2)));
        assert!(direct.validate_and_insert(row(JsonValue::Float(1.0), JsonValue::Int(0))).is_err());
        assert!(direct.validate_and_insert(row(JsonValue::String("1".into()), JsonValue::Int(0))).is_err());
        assert!(direct.validate_and_insert(row(JsonValue::Int(1i64 << 40), JsonValue::Int(0))).is_err());
        assert!(direct.validate_and_insert(row(JsonValue::Int(2), JsonValue::String("bad".into()))).is_err());

        // Inside Multi-Raft apply: unstamped or below level keeps legacy raw-JSON behavior;
        // at LEVEL_RELATIONAL_TYPE_COERCION enforces strict coercion.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 31, || {
            let mut unstamped = make_tbl();
            unstamped.validate_and_insert(row(JsonValue::Int(1), JsonValue::String("bad".into()))).unwrap();
            unstamped.validate_and_insert(row(JsonValue::Float(1.0), JsonValue::Int(0))).unwrap();
            assert_eq!(unstamped.rows.len(), 2);

            {
                let _below = ApplyLevelScope::enter(LEVEL_RELATIONAL_TYPE_COERCION - 1);
                let mut below = make_tbl();
                below.validate_and_insert(row(JsonValue::Int(1i64 << 40), JsonValue::String("bad".into()))).unwrap();
                assert_eq!(below.rows.len(), 1);
            }
            {
                let _adopted = ApplyLevelScope::enter(LEVEL_RELATIONAL_TYPE_COERCION);
                let mut adopted = make_tbl();
                adopted.validate_and_insert(row(JsonValue::Int(1), JsonValue::Float(1.5))).unwrap();
                assert_eq!(adopted.rows[0].get("v"), Some(&JsonValue::Int(2)));
                assert!(adopted.validate_and_insert(row(JsonValue::String("1".into()), JsonValue::Int(0))).is_err());
                assert!(adopted.validate_and_insert(row(JsonValue::Int(1i64 << 40), JsonValue::Int(0))).is_err());
            }
        });

        // Migration statement outside Raft keeps legacy behavior.
        let _migration = crate::engine::ReplicatedApplyGuard::enter(0);
        let mut mig = make_tbl();
        mig.validate_and_insert(row(JsonValue::Int(1i64 << 40), JsonValue::String("legacy".into()))).unwrap();
        assert_eq!(mig.rows.len(), 1);
    }

    #[test]
    fn relational_non_finite_float_persistence_follows_entry_apply_level() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_RELATIONAL_TYPE_COERCION};

        let make_tbl = || {
            let mut tbl = UserTable::new(
                "nf_rel".into(),
                vec![
                    ColumnDef {
                        name: "id".into(),
                        col_type: "INT".into(),
                        primary_key: true,
                        not_null: true,
                    },
                    ColumnDef {
                        name: "x".into(),
                        col_type: "FLOAT".into(),
                        primary_key: false,
                        not_null: false,
                    },
                ],
            );
            for (id, val) in [
                (1, JsonValue::Float(f64::NAN)),
                (2, JsonValue::Float(f64::INFINITY)),
                (3, JsonValue::Float(f64::NEG_INFINITY)),
                (4, JsonValue::Float(1.5)),
            ] {
                let mut m = BTreeMap::new();
                m.insert("id".into(), JsonValue::Int(id));
                m.insert("x".into(), val);
                tbl.rows.push(m);
            }
            tbl
        };

        // Direct encoding writes the non_finite_floats side list and restores IEEE specials.
        let direct_bytes = make_tbl().encode_bin();
        assert!(
            std::str::from_utf8(&direct_bytes)
                .unwrap()
                .contains("non_finite_floats")
        );
        let direct_reloaded = UserTable::decode_bin(&direct_bytes).unwrap();
        assert!(matches!(direct_reloaded.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
        assert_eq!(direct_reloaded.rows[1]["x"], JsonValue::Float(f64::INFINITY));
        assert_eq!(direct_reloaded.rows[2]["x"], JsonValue::Float(f64::NEG_INFINITY));
        assert_eq!(direct_reloaded.rows[3]["x"], JsonValue::Float(1.5));

        // Inside Multi-Raft apply: unstamped and level-1 entries omit the side list on encode
        // (matching earlier releases that serialize non-finite floats as JSON null), while
        // level-2 entries write it. Decode always restores any side list present in stored bytes.
        let mut unstamped_bytes = Vec::new();
        let mut lvl1_bytes = Vec::new();
        let mut lvl2_bytes = Vec::new();
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 32, || {
            unstamped_bytes = make_tbl().encode_bin();
            assert!(
                !std::str::from_utf8(&unstamped_bytes)
                    .unwrap()
                    .contains("non_finite_floats"),
                "unstamped Multi-Raft encode_bin must omit non_finite_floats"
            );
            {
                let _below = ApplyLevelScope::enter(LEVEL_RELATIONAL_TYPE_COERCION - 1);
                lvl1_bytes = make_tbl().encode_bin();
                assert!(
                    !std::str::from_utf8(&lvl1_bytes)
                        .unwrap()
                        .contains("non_finite_floats"),
                    "level-1 encode_bin must omit non_finite_floats"
                );
                // Decode follows the stored bytes, never dropping an existing side list.
                let from_direct_at_lvl1 = UserTable::decode_bin(&direct_bytes).unwrap();
                assert!(matches!(from_direct_at_lvl1.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
                assert_eq!(from_direct_at_lvl1.rows[1]["x"], JsonValue::Float(f64::INFINITY));
                assert_eq!(from_direct_at_lvl1.rows[2]["x"], JsonValue::Float(f64::NEG_INFINITY));
                assert_eq!(from_direct_at_lvl1.rows[3]["x"], JsonValue::Float(1.5));
            }
            {
                let _adopted = ApplyLevelScope::enter(LEVEL_RELATIONAL_TYPE_COERCION);
                lvl2_bytes = make_tbl().encode_bin();
                assert!(
                    std::str::from_utf8(&lvl2_bytes)
                        .unwrap()
                        .contains("non_finite_floats"),
                    "level-2 encode_bin must write non_finite_floats"
                );
            }
        });

        // Subsequent direct reads see NULL for unstamped/level-1 bytes and IEEE specials for level-2.
        for bytes in [&unstamped_bytes, &lvl1_bytes] {
            let reloaded = UserTable::decode_bin(bytes).unwrap();
            assert_eq!(reloaded.rows[0]["x"], JsonValue::Null);
            assert_eq!(reloaded.rows[1]["x"], JsonValue::Null);
            assert_eq!(reloaded.rows[2]["x"], JsonValue::Null);
            assert_eq!(reloaded.rows[3]["x"], JsonValue::Float(1.5));
        }

        let reloaded_lvl2 = UserTable::decode_bin(&lvl2_bytes).unwrap();
        assert!(matches!(reloaded_lvl2.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
        assert_eq!(reloaded_lvl2.rows[1]["x"], JsonValue::Float(f64::INFINITY));
        assert_eq!(reloaded_lvl2.rows[2]["x"], JsonValue::Float(f64::NEG_INFINITY));
        assert_eq!(reloaded_lvl2.rows[3]["x"], JsonValue::Float(1.5));

        // Single-node migration (ReplicatedApplyGuard outside Multi-Raft) preserves existing
        // non-finite floats across both decode and encode.
        let mig_bytes = {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            let decoded = UserTable::decode_bin(&direct_bytes).unwrap();
            assert!(matches!(decoded.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
            assert_eq!(decoded.rows[1]["x"], JsonValue::Float(f64::INFINITY));
            assert_eq!(decoded.rows[2]["x"], JsonValue::Float(f64::NEG_INFINITY));
            decoded.encode_bin()
        };
        let reloaded_mig = UserTable::decode_bin(&mig_bytes).unwrap();
        assert!(matches!(reloaded_mig.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
        assert_eq!(reloaded_mig.rows[1]["x"], JsonValue::Float(f64::INFINITY));
        assert_eq!(reloaded_mig.rows[2]["x"], JsonValue::Float(f64::NEG_INFINITY));
        assert_eq!(reloaded_mig.rows[3]["x"], JsonValue::Float(1.5));
    }

    #[test]
    fn relational_float_specials_exact_numeric_and_legacy_dup_pk_update() {
        // 1. FLOAT / REAL / DOUBLE store and persist actual IEEE NaN and ±Infinity values.
        let mut f_tbl = UserTable::new(
            "floats_rel".into(),
            vec![
                ColumnDef { name: "id".into(), col_type: "INT".into(), primary_key: true, not_null: true },
                ColumnDef { name: "x".into(), col_type: "FLOAT".into(), primary_key: false, not_null: true },
                ColumnDef { name: "y".into(), col_type: "DOUBLE PRECISION".into(), primary_key: false, not_null: false },
            ],
        );
        let mut r1 = BTreeMap::new();
        r1.insert("id".into(), JsonValue::Int(1));
        r1.insert("x".into(), JsonValue::String("NaN".into()));
        r1.insert("y".into(), JsonValue::String("Infinity".into()));
        f_tbl.validate_and_insert(r1).unwrap();

        let mut r2 = BTreeMap::new();
        r2.insert("id".into(), JsonValue::Int(2));
        r2.insert("x".into(), JsonValue::String("-inf".into()));
        r2.insert("y".into(), JsonValue::Float(f64::NEG_INFINITY));
        f_tbl.validate_and_insert(r2).unwrap();

        let reloaded = UserTable::decode_bin(&f_tbl.encode_bin()).unwrap();
        assert!(matches!(reloaded.rows[0]["x"], JsonValue::Float(f) if f.is_nan()));
        assert_eq!(reloaded.rows[0]["y"], JsonValue::Float(f64::INFINITY));
        assert_eq!(reloaded.rows[1]["x"], JsonValue::Float(f64::NEG_INFINITY));
        assert_eq!(reloaded.rows[1]["y"], JsonValue::Float(f64::NEG_INFINITY));

        // 2. NUMERIC / DECIMAL preserve exact precision and non-finite specials across encode/decode.
        let mut n_tbl = UserTable::new(
            "num_rel".into(),
            vec![
                ColumnDef { name: "id".into(), col_type: "INT".into(), primary_key: true, not_null: true },
                ColumnDef { name: "amount".into(), col_type: "NUMERIC".into(), primary_key: false, not_null: false },
            ],
        );
        let mut nr1 = BTreeMap::new();
        nr1.insert("id".into(), JsonValue::Int(1));
        nr1.insert("amount".into(), JsonValue::Int(9_007_199_254_740_993));
        n_tbl.validate_and_insert(nr1).unwrap();
        assert_eq!(n_tbl.rows[0]["amount"], JsonValue::Int(9_007_199_254_740_993));

        let mut nr2 = BTreeMap::new();
        nr2.insert("id".into(), JsonValue::Int(2));
        nr2.insert("amount".into(), JsonValue::String("12345678901234567.25".into()));
        n_tbl.validate_and_insert(nr2).unwrap();
        assert_eq!(
            n_tbl.rows[1]["amount"],
            JsonValue::String("12345678901234567.25".into())
        );

        let mut nr3 = BTreeMap::new();
        nr3.insert("id".into(), JsonValue::Int(3));
        nr3.insert("amount".into(), JsonValue::Float(f64::NAN));
        n_tbl.validate_and_insert(nr3).unwrap();
        let n_reloaded = UserTable::decode_bin(&n_tbl.encode_bin()).unwrap();
        assert_eq!(n_reloaded.rows[2]["amount"], JsonValue::String("NaN".into()));

        let mut bad_num = BTreeMap::new();
        bad_num.insert("id".into(), JsonValue::Int(4));
        bad_num.insert("amount".into(), JsonValue::String("not-a-number".into()));
        assert!(n_tbl.validate_and_insert(bad_num).is_err());

        // 3. Upgraded table with legacy duplicate PKs (1, 1.0, "1") permits non-PK UPDATEs across
        //    all three duplicate rows, while rejecting any PK-changing collision (single- or multi-row).
        let mut legacy = UserTable::new(
            "legacy_pk".into(),
            vec![
                ColumnDef { name: "id".into(), col_type: "INT".into(), primary_key: true, not_null: true },
                ColumnDef { name: "note".into(), col_type: "TEXT".into(), primary_key: false, not_null: false },
            ],
        );
        let mk = |id: JsonValue, note: &str| {
            let mut m = BTreeMap::new();
            m.insert("id".into(), id);
            m.insert("note".into(), JsonValue::String(note.into()));
            m
        };
        legacy.rows = vec![
            mk(JsonValue::Int(1), "a"),
            mk(JsonValue::Float(1.0), "b"),
            mk(JsonValue::String("1".into()), "c"),
            mk(JsonValue::Int(2), "keep"),
        ];
        let rows = legacy.rows.clone();
        legacy.validate_and_replace_rows(rows, &[], &["note"]).unwrap();
        // Unrelated UPDATE on row 3 (id=2) succeeds despite legacy duplicates at 0..3.
        let mut rows = legacy.rows.clone();
        rows[3].insert("note".into(), JsonValue::String("updated".into()));
        legacy.validate_and_replace_rows(rows, &[3], &["note"]).unwrap();
        assert_eq!(legacy.rows[3]["note"], JsonValue::String("updated".into()));
        // Updating all three legacy duplicate rows (1, 1.0, '1') without changing their PK succeeds.
        let mut rows = legacy.rows.clone();
        rows[0].insert("note".into(), JsonValue::String("a2".into()));
        rows[1].insert("note".into(), JsonValue::String("b2".into()));
        rows[2].insert("note".into(), JsonValue::String("c2".into()));
        legacy.validate_and_replace_rows(rows, &[0, 1, 2], &["note"]).unwrap();
        assert_eq!(legacy.rows[0]["note"], JsonValue::String("a2".into()));
        assert_eq!(legacy.rows[1]["note"], JsonValue::String("b2".into()));
        assert_eq!(legacy.rows[2]["note"], JsonValue::String("c2".into()));
        // Single-row PK collision rejected.
        let mut colliding = legacy.rows.clone();
        colliding[3].insert("id".into(), JsonValue::Int(1));
        assert!(legacy.validate_and_replace_rows(colliding, &[3], &["id"]).is_err());
        // Multi-row UPDATE setting id=1 across all four rows (including kept id=1 rows) MUST fail!
        let mut multi_colliding = legacy.rows.clone();
        for row in &mut multi_colliding {
            row.insert("id".into(), JsonValue::Int(1));
        }
        assert!(legacy.validate_and_replace_rows(multi_colliding, &[0, 1, 2, 3], &["id"]).is_err());

        // Clean table multi-row UPDATE setting id=5 over {5, 6} MUST fail!
        let mut clean = UserTable::new(
            "clean_pk".into(),
            vec![
                ColumnDef { name: "id".into(), col_type: "INT".into(), primary_key: true, not_null: true },
                ColumnDef { name: "note".into(), col_type: "TEXT".into(), primary_key: false, not_null: false },
            ],
        );
        clean.validate_and_insert(mk(JsonValue::Int(5), "five")).unwrap();
        clean.validate_and_insert(mk(JsonValue::Int(6), "six")).unwrap();
        let mut set_five = clean.rows.clone();
        set_five[0].insert("id".into(), JsonValue::Int(5));
        set_five[1].insert("id".into(), JsonValue::Int(5));
        assert!(clean.validate_and_replace_rows(set_five, &[0, 1], &["id"]).is_err());
    }
}
