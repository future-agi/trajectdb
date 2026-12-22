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
        row.entry("_rowid".into())
            .or_insert_with(|| JsonValue::Int(self.next_rowid as i64));
        self.next_rowid += 1;
        self.rows.push(row);
        self.updated_ns = now_unix_nanos();
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "columns".into(),
            JsonValue::Array(self.columns.iter().map(|c| c.to_json()).collect()),
        );
        m.insert(
            "rows".into(),
            JsonValue::Array(
                self.rows
                    .iter()
                    .map(|r| JsonValue::Object(r.clone()))
                    .collect(),
            ),
        );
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
        let mut rows = Vec::new();
        if let Some(arr) = v.get("rows").and_then(|x| x.as_array()) {
            for r in arr {
                if let JsonValue::Object(map) = r {
                    rows.push(map.clone());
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

/// Built-in span/score writes buffered inside an explicit session transaction until `COMMIT`.
#[derive(Debug, Clone)]
pub enum StagedBuiltinWrite {
    Spans {
        spans: Vec<crate::model::span::Span>,
        lww: bool,
        role: Option<String>,
    },
    BranchSpans {
        branch: String,
        tenant: String,
        spans: Vec<crate::model::span::Span>,
        role: Option<String>,
    },
    Scores {
        scores: Vec<crate::model::eval::EvalScore>,
        role: Option<String>,
    },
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
    /// Built-in `spans` / `scores` SQL inserts buffered until `COMMIT` (discarded on `ROLLBACK`).
    pub staged_builtin_writes: Vec<StagedBuiltinWrite>,
    /// Stack of `(savepoint_name, staged_tables_snapshot, staged_builtin_writes_len)` for `ROLLBACK TO SAVEPOINT`.
    pub savepoints: Vec<(String, HashMap<String, Option<UserTable>>, usize)>,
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
            staged_builtin_writes: Vec::new(),
            savepoints: Vec::new(),
        }
    }

    pub fn has_staged_writes(&self) -> bool {
        !self.staged_tables.is_empty() || !self.staged_builtin_writes.is_empty()
    }

    pub fn savepoint(&mut self, name: &str) {
        self.savepoints.push((
            name.to_ascii_lowercase(),
            self.staged_tables.clone(),
            self.staged_builtin_writes.len(),
        ));
    }

    pub fn release_savepoint(&mut self, name: &str) -> Result<()> {
        let target = name.to_ascii_lowercase();
        if let Some(pos) = self.savepoints.iter().rposition(|(n, _, _)| n == &target) {
            self.savepoints.truncate(pos);
            Ok(())
        } else {
            Err(DbError::NotFound(format!("savepoint '{name}' not found")))
        }
    }

    pub fn rollback_to_savepoint(&mut self, name: &str) -> Result<()> {
        let target = name.to_ascii_lowercase();
        if let Some(pos) = self.savepoints.iter().rposition(|(n, _, _)| n == &target) {
            let (_, tables, builtin_len) = &self.savepoints[pos];
            self.staged_tables = tables.clone();
            self.staged_builtin_writes.truncate(*builtin_len);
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
}
