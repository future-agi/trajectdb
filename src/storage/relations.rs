//! Relational User Tables (`CREATE TABLE`, `INSERT`, `UPDATE`, `DELETE`, `ALTER TABLE`),
//! ACID Transaction Buffer (`BEGIN`, `SAVEPOINT`, `ROLLBACK`, `COMMIT`),
//! User-Defined Secondary Skipping Indexes (`BLOOM` / `MINMAX` / `HASH`),
//! and Postgres-style Table Statistics (`ANALYZE` -> `table_stats`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;

static NEXT_LIVE_ROW_UID: AtomicU64 = AtomicU64::new(1);

#[inline]
fn alloc_live_row_uid() -> u64 {
    NEXT_LIVE_ROW_UID.fetch_add(1, Ordering::Relaxed)
}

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

/// Encode a `u64` into JSON without precision loss across the full `u64` range.
#[inline]
pub(crate) fn u64_to_json(v: u64) -> JsonValue {
    if v <= i64::MAX as u64 {
        JsonValue::Int(v as i64)
    } else {
        JsonValue::String(v.to_string())
    }
}

/// Hashable primary-key representation matching `JsonValue::PartialEq` exactly:
/// - `-0.0` normalizes to `+0.0` (since `0.0 == -0.0`),
/// - `Int(n)` and `Float(n as f64)` remain distinct,
/// - `+Inf` and `-Inf` remain distinct and self-equal,
/// - any value containing `NaN` returns `None` from `from_json` (never equals any value).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum PkKey {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(u64),
    String(String),
    Array(Vec<PkKey>),
    Object(BTreeMap<String, PkKey>),
}

impl PkKey {
    pub(crate) fn from_json(val: &JsonValue) -> Option<Self> {
        match val {
            JsonValue::Null => Some(Self::Null),
            JsonValue::Bool(b) => Some(Self::Bool(*b)),
            JsonValue::Int(i) => Some(Self::Int(*i)),
            JsonValue::UInt(u) => Some(if let Ok(i) = i64::try_from(*u) {
                Self::Int(i)
            } else {
                Self::UInt(*u)
            }),
            JsonValue::Float(f) => {
                if f.is_nan() {
                    None
                } else if *f == 0.0 {
                    Some(Self::Float(0.0f64.to_bits()))
                } else {
                    Some(Self::Float(f.to_bits()))
                }
            }
            JsonValue::String(s) => Some(Self::String(s.clone())),
            JsonValue::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(Self::from_json(item)?);
                }
                Some(Self::Array(out))
            }
            JsonValue::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    out.insert(k.clone(), Self::from_json(v)?);
                }
                Some(Self::Object(out))
            }
        }
    }
}

/// Maps a `_rowid` to one or more row indices in `UserTable::rows` without heap allocation
/// in the common unique-rowid case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowIdEntry {
    One(usize),
    Many(Vec<usize>),
}

impl RowIdEntry {
    pub fn push(&mut self, idx: usize) {
        match self {
            Self::One(existing) => {
                let a = *existing;
                *self = Self::Many(vec![a, idx]);
            }
            Self::Many(list) => list.push(idx),
        }
    }

    pub fn unique(&self) -> Option<usize> {
        match self {
            Self::One(idx) => Some(*idx),
            Self::Many(_) => None,
        }
    }

    pub fn is_ambiguous(&self) -> bool {
        matches!(self, Self::Many(_))
    }

    /// Remove `idx` from this entry. Returns `true` when no indices remain.
    pub fn remove_idx(&mut self, idx: usize) -> bool {
        match self {
            Self::One(existing) => *existing == idx,
            Self::Many(list) => {
                list.retain(|&i| i != idx);
                match list.len() {
                    0 => true,
                    1 => {
                        *self = Self::One(list[0]);
                        false
                    }
                    _ => false,
                }
            }
        }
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
    /// Highest local WAL LSN already applied to this table image (persisted in local SST
    /// checkpoints so crash-recovery replay skips already-checkpointed deltas deterministically).
    pub last_wal_lsn: u64,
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
            last_wal_lsn: 0,
        }
    }

    pub fn primary_key_col(&self) -> Option<&str> {
        self.columns
            .iter()
            .find(|c| c.primary_key)
            .map(|c| c.name.as_str())
    }

    pub fn validate_and_insert(&mut self, row: BTreeMap<String, JsonValue>) -> Result<()> {
        let mut stmt_now_ns: Option<i128> = None;
        self.validate_and_insert_at(row, &mut stmt_now_ns)
    }

    pub fn validate_and_insert_at(
        &mut self,
        mut row: BTreeMap<String, JsonValue>,
        stmt_now_ns: &mut Option<i128>,
    ) -> Result<()> {
        let strict_temporal = crate::cluster::apply_level::apply_semantics_at_least_forwarded(
            crate::cluster::apply_level::LEVEL_STRICT_TEMPORAL_VALUES,
        );
        let allow_wall_clock = crate::cluster::apply_level::forwarded_apply_level().is_none();
        for col in &self.columns {
            if strict_temporal
                && let Some(cur) = row.get(&col.name)
                && let Some(norm) =
                    crate::storage::custom_tables::validate_and_normalize_temporal_value_for_type_name_at(
                        &col.name,
                        &col.col_type,
                        cur,
                        allow_wall_clock,
                        stmt_now_ns,
                    )?
            {
                row.insert(col.name.clone(), norm);
            }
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

    fn to_json_inner(&self, include_wal_lsn: bool) -> JsonValue {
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
        m.insert("next_rowid".into(), u64_to_json(self.next_rowid));
        m.insert("created_ns".into(), u64_to_json(self.created_ns));
        m.insert("updated_ns".into(), u64_to_json(self.updated_ns));
        if include_wal_lsn && self.last_wal_lsn > 0 {
            m.insert("last_wal_lsn".into(), u64_to_json(self.last_wal_lsn));
        }
        JsonValue::Object(m)
    }

    pub fn to_json(&self) -> JsonValue {
        self.to_json_inner(true)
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
            last_wal_lsn: v
                .get("last_wal_lsn")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json_inner(true).to_canonical_string().into_bytes()
    }

    /// Encode whole-table snapshot without node-local `last_wal_lsn` (for Multi-Raft snapshot
    /// streaming so a leader's local LSN never leaks into a follower's LSN space).
    pub fn encode_bin_for_snapshot(&self) -> Vec<u8> {
        let bytes = self.to_json_inner(false).to_canonical_string().into_bytes();
        #[cfg(test)]
        add_user_table_snapshot_encode_bytes(bytes.len());
        bytes
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// O(1) relational-table WAL delta operation stored under `WalRecordType::UserTableDelta`.
#[derive(Debug, Clone, PartialEq)]
pub enum UserTableDeltaOp {
    CreateTable {
        table: String,
        columns: Vec<ColumnDef>,
        created_ns: u64,
    },
    AlterAddColumn {
        table: String,
        column: ColumnDef,
    },
    DropTable {
        table: String,
    },
    TruncateTable {
        table: String,
    },
    InsertRows {
        table: String,
        rows: Vec<BTreeMap<String, JsonValue>>,
        next_rowid: u64,
    },
    UpdateRows {
        table: String,
        rows: Vec<(i64, BTreeMap<String, JsonValue>)>,
        /// Optional exact row indices (parallel to `rows`) used when a target `_rowid` is
        /// duplicated or non-integer so updates always address the exact row.
        positions: Option<Vec<usize>>,
    },
    DeleteRows {
        table: String,
        rowids: Vec<i64>,
        /// Optional exact row indices used when a target `_rowid` is duplicated or non-integer.
        positions: Option<Vec<usize>>,
    },
    CommitTx,
    RollbackTx,
}

impl UserTableDeltaOp {
    pub fn table_name(&self) -> Option<&str> {
        match self {
            Self::CreateTable { table, .. }
            | Self::AlterAddColumn { table, .. }
            | Self::DropTable { table }
            | Self::TruncateTable { table }
            | Self::InsertRows { table, .. }
            | Self::UpdateRows { table, .. }
            | Self::DeleteRows { table, .. } => Some(table.as_str()),
            Self::CommitTx | Self::RollbackTx => None,
        }
    }
}

/// Transactional WAL payload for `WalRecordType::UserTableDelta`.
///
/// - `tx_id == 0`: autocommit atomic operation (applied immediately on replay).
/// - `tx_id > 0`: transactional operation buffered until a matching `CommitTx` for `tx_id`
///   is replayed; uncommitted or rolled-back transactions (including torn tails) are discarded.
#[derive(Debug, Clone, PartialEq)]
pub struct UserTableWalRecord {
    pub tx_id: u64,
    pub updated_ns: u64,
    pub op: UserTableDeltaOp,
    /// Optional upstream leader WAL LSN persisted on a WAL-shipping follower so crash recovery
    /// before the replicated cursor advances skips already-applied deltas idempotently.
    pub origin_lsn: Option<u64>,
}

impl UserTableWalRecord {
    pub fn new(tx_id: u64, updated_ns: u64, op: UserTableDeltaOp) -> Self {
        Self {
            tx_id,
            updated_ns,
            op,
            origin_lsn: None,
        }
    }

    pub fn with_origin_lsn(mut self, origin_lsn: u64) -> Self {
        self.origin_lsn = Some(origin_lsn);
        self
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("tx_id".into(), u64_to_json(self.tx_id));
        m.insert("updated_ns".into(), u64_to_json(self.updated_ns));
        if let Some(origin_lsn) = self.origin_lsn {
            m.insert("origin_lsn".into(), u64_to_json(origin_lsn));
        }
        match &self.op {
            UserTableDeltaOp::CreateTable {
                table,
                columns,
                created_ns,
            } => {
                m.insert("op".into(), JsonValue::String("create".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert(
                    "columns".into(),
                    JsonValue::Array(columns.iter().map(|c| c.to_json()).collect()),
                );
                m.insert("created_ns".into(), u64_to_json(*created_ns));
            }
            UserTableDeltaOp::AlterAddColumn { table, column } => {
                m.insert("op".into(), JsonValue::String("alter_add_col".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert("column".into(), column.to_json());
            }
            UserTableDeltaOp::DropTable { table } => {
                m.insert("op".into(), JsonValue::String("drop".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
            }
            UserTableDeltaOp::TruncateTable { table } => {
                m.insert("op".into(), JsonValue::String("truncate".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
            }
            UserTableDeltaOp::InsertRows {
                table,
                rows,
                next_rowid,
            } => {
                m.insert("op".into(), JsonValue::String("insert".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert(
                    "rows".into(),
                    JsonValue::Array(rows.iter().map(|r| JsonValue::Object(r.clone())).collect()),
                );
                m.insert("next_rowid".into(), u64_to_json(*next_rowid));
            }
            UserTableDeltaOp::UpdateRows {
                table,
                rows,
                positions,
            } => {
                m.insert("op".into(), JsonValue::String("update".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert(
                    "rows".into(),
                    JsonValue::Array(
                        rows.iter()
                            .map(|(rid, r)| {
                                JsonValue::Array(vec![
                                    JsonValue::Int(*rid),
                                    JsonValue::Object(r.clone()),
                                ])
                            })
                            .collect(),
                    ),
                );
                if let Some(pos_list) = positions {
                    m.insert(
                        "positions".into(),
                        JsonValue::Array(pos_list.iter().map(|&p| u64_to_json(p as u64)).collect()),
                    );
                }
            }
            UserTableDeltaOp::DeleteRows {
                table,
                rowids,
                positions,
            } => {
                m.insert("op".into(), JsonValue::String("delete".into()));
                m.insert("table".into(), JsonValue::String(table.clone()));
                m.insert(
                    "rowids".into(),
                    JsonValue::Array(rowids.iter().map(|r| JsonValue::Int(*r)).collect()),
                );
                if let Some(pos_list) = positions {
                    m.insert(
                        "positions".into(),
                        JsonValue::Array(pos_list.iter().map(|&p| u64_to_json(p as u64)).collect()),
                    );
                }
            }
            UserTableDeltaOp::CommitTx => {
                m.insert("op".into(), JsonValue::String("commit".into()));
            }
            UserTableDeltaOp::RollbackTx => {
                m.insert("op".into(), JsonValue::String("rollback".into()));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let tx_id = v
            .get("tx_id")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("user table delta missing tx_id".into()))?;
        let updated_ns = v
            .get("updated_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or_else(now_unix_nanos);
        let op_str = v
            .get("op")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("user table delta missing op".into()))?;
        let req_table = || -> Result<String> {
            v.get("table")
                .and_then(|x| x.as_str())
                .map(|s| s.to_ascii_lowercase())
                .ok_or_else(|| DbError::Corruption("user table delta missing table".into()))
        };
        let op = match op_str {
            "create" => {
                let table = req_table()?;
                let mut columns = Vec::new();
                if let Some(arr) = v.get("columns").and_then(|x| x.as_array()) {
                    for c in arr {
                        columns.push(ColumnDef::from_json(c)?);
                    }
                }
                let created_ns = v
                    .get("created_ns")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(updated_ns);
                UserTableDeltaOp::CreateTable {
                    table,
                    columns,
                    created_ns,
                }
            }
            "alter_add_col" => {
                let table = req_table()?;
                let col_val = v.get("column").ok_or_else(|| {
                    DbError::Corruption("user table alter_add_col delta missing column".into())
                })?;
                UserTableDeltaOp::AlterAddColumn {
                    table,
                    column: ColumnDef::from_json(col_val)?,
                }
            }
            "drop" => UserTableDeltaOp::DropTable {
                table: req_table()?,
            },
            "truncate" => UserTableDeltaOp::TruncateTable {
                table: req_table()?,
            },
            "insert" => {
                let table = req_table()?;
                let mut rows = Vec::new();
                if let Some(arr) = v.get("rows").and_then(|x| x.as_array()) {
                    for r in arr {
                        if let JsonValue::Object(map) = r {
                            rows.push(map.clone());
                        } else {
                            return Err(DbError::Corruption(
                                "user table insert delta row is not an object".into(),
                            ));
                        }
                    }
                }
                let next_rowid = v.get("next_rowid").and_then(|x| x.as_u64()).unwrap_or(1);
                UserTableDeltaOp::InsertRows {
                    table,
                    rows,
                    next_rowid,
                }
            }
            "update" => {
                let table = req_table()?;
                let mut rows = Vec::new();
                if let Some(arr) = v.get("rows").and_then(|x| x.as_array()) {
                    for item in arr {
                        let pair = item.as_array().ok_or_else(|| {
                            DbError::Corruption(
                                "user table update delta entry must be [rowid, row]".into(),
                            )
                        })?;
                        if pair.len() != 2 {
                            return Err(DbError::Corruption(
                                "user table update delta entry must have 2 elements".into(),
                            ));
                        }
                        let rid = pair[0].as_i64().ok_or_else(|| {
                            DbError::Corruption("user table update delta missing rowid".into())
                        })?;
                        let map = pair[1].as_object().ok_or_else(|| {
                            DbError::Corruption("user table update delta row is not an object".into())
                        })?;
                        rows.push((rid, map.clone()));
                    }
                }
                let positions = match v.get("positions") {
                    Some(arr_val) => {
                        let arr = arr_val.as_array().ok_or_else(|| {
                            DbError::Corruption(
                                "user table update delta positions must be an array".into(),
                            )
                        })?;
                        let mut out = Vec::with_capacity(arr.len());
                        for p in arr {
                            let idx = p.as_u64().ok_or_else(|| {
                                DbError::Corruption(
                                    "user table update delta position must be unsigned integer"
                                        .into(),
                                )
                            })?;
                            out.push(idx as usize);
                        }
                        Some(out)
                    }
                    None => None,
                };
                UserTableDeltaOp::UpdateRows {
                    table,
                    rows,
                    positions,
                }
            }
            "delete" => {
                let table = req_table()?;
                let mut rowids = Vec::new();
                if let Some(arr) = v.get("rowids").and_then(|x| x.as_array()) {
                    for r in arr {
                        let rid = r.as_i64().ok_or_else(|| {
                            DbError::Corruption("user table delete delta rowid must be integer".into())
                        })?;
                        rowids.push(rid);
                    }
                }
                let positions = match v.get("positions") {
                    Some(arr_val) => {
                        let arr = arr_val.as_array().ok_or_else(|| {
                            DbError::Corruption(
                                "user table delete delta positions must be an array".into(),
                            )
                        })?;
                        let mut out = Vec::with_capacity(arr.len());
                        for p in arr {
                            let idx = p.as_u64().ok_or_else(|| {
                                DbError::Corruption(
                                    "user table delete delta position must be unsigned integer"
                                        .into(),
                                )
                            })?;
                            out.push(idx as usize);
                        }
                        Some(out)
                    }
                    None => None,
                };
                UserTableDeltaOp::DeleteRows {
                    table,
                    rowids,
                    positions,
                }
            }
            "commit" => UserTableDeltaOp::CommitTx,
            "rollback" => UserTableDeltaOp::RollbackTx,
            other => {
                return Err(DbError::Corruption(format!(
                    "unknown user table delta op '{other}'"
                )));
            }
        };
        let origin_lsn = v.get("origin_lsn").and_then(|x| x.as_u64());
        Ok(Self {
            tx_id,
            updated_ns,
            op,
            origin_lsn,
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

/// Returns `true` when `payload` encodes an open (non-terminal) transactional `UserTableDelta`
/// record (`tx_id > 0` and not `CommitTx` / `RollbackTx`), used by WAL shipping to avoid splitting
/// a committed transaction across page boundaries.
pub fn is_open_user_tx_delta(payload: &[u8]) -> bool {
    match UserTableWalRecord::decode_bin(payload) {
        Ok(rec) => {
            rec.tx_id > 0
                && !matches!(
                    rec.op,
                    UserTableDeltaOp::CommitTx | UserTableDeltaOp::RollbackTx
                )
        }
        Err(_) => false,
    }
}

/// Indexed live in-memory relational table supporting O(1) inserts, O(1) per-column PK checks,
/// and O(1) rowid-addressed updates while preserving exact insertion row order and duplicate
/// `_rowid` values.
#[derive(Debug, Clone)]
pub struct LiveUserTable {
    pub table: UserTable,
    /// `_rowid -> index(es) in table.rows` (preserves duplicates verbatim)
    pub rowid_index: HashMap<i64, RowIdEntry>,
    /// Stable per-row in-memory identity parallel 1:1 to `table.rows`.
    pub row_uids: Vec<u64>,
    /// `row_uid -> current index in table.rows`
    uid_index: HashMap<u64, usize>,
    /// `pk_col_name -> (PkKey -> count of live rows with that value)`
    pub(crate) pk_counts: HashMap<String, HashMap<PkKey, usize>>,
}

impl LiveUserTable {
    pub fn from_user_table(mut table: UserTable) -> Self {
        let mut rowid_index: HashMap<i64, RowIdEntry> = HashMap::with_capacity(table.rows.len());
        let mut row_uids: Vec<u64> = Vec::with_capacity(table.rows.len());
        let mut uid_index: HashMap<u64, usize> = HashMap::with_capacity(table.rows.len());
        let pk_cols: Vec<String> = table
            .columns
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.clone())
            .collect();
        let mut pk_counts: HashMap<String, HashMap<PkKey, usize>> = HashMap::new();
        let mut next_rowid = table.next_rowid.max(1);
        for (idx, row) in table.rows.iter_mut().enumerate() {
            let rid_opt = match row.get("_rowid").and_then(|v| v.as_i64()) {
                Some(r) => Some(r),
                None => {
                    if row.contains_key("_rowid") {
                        // Preserve explicit non-integer `_rowid` verbatim.
                        None
                    } else {
                        let r = next_rowid as i64;
                        next_rowid = next_rowid.saturating_add(1);
                        row.insert("_rowid".into(), JsonValue::Int(r));
                        Some(r)
                    }
                }
            };
            if let Some(rid) = rid_opt {
                rowid_index
                    .entry(rid)
                    .and_modify(|e| e.push(idx))
                    .or_insert(RowIdEntry::One(idx));
            }
            let uid = alloc_live_row_uid();
            row_uids.push(uid);
            uid_index.insert(uid, idx);
            for pk in &pk_cols {
                let val = row.get(pk).unwrap_or(&JsonValue::Null);
                if let Some(key) = PkKey::from_json(val) {
                    *pk_counts
                        .entry(pk.clone())
                        .or_default()
                        .entry(key)
                        .or_insert(0) += 1;
                }
            }
        }
        table.next_rowid = next_rowid;
        Self {
            table,
            rowid_index,
            row_uids,
            uid_index,
            pk_counts,
        }
    }

    #[inline]
    pub fn uid_pos(&self, uid: u64) -> Option<usize> {
        self.uid_index.get(&uid).copied()
    }

    #[inline]
    pub fn row_uid_at(&self, idx: usize) -> Option<u64> {
        self.row_uids.get(idx).copied()
    }

    #[inline]
    pub fn pk_cols(&self) -> Vec<String> {
        self.table
            .columns
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.clone())
            .collect()
    }

    #[inline]
    pub(crate) fn pk_count(&self, pk_col: &str, pk_key: &PkKey) -> usize {
        self.pk_counts
            .get(pk_col)
            .and_then(|m| m.get(pk_key))
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    pub fn rowid_unique(&self, rid: i64) -> Option<usize> {
        self.rowid_index.get(&rid).and_then(RowIdEntry::unique)
    }

    #[inline]
    pub fn rowid_is_ambiguous(&self, rid: i64) -> bool {
        self.rowid_index
            .get(&rid)
            .is_some_and(RowIdEntry::is_ambiguous)
    }

    fn rowid_insert(&mut self, rid: i64, idx: usize) {
        self.rowid_index
            .entry(rid)
            .and_modify(|e| e.push(idx))
            .or_insert(RowIdEntry::One(idx));
    }

    fn rowid_remove(&mut self, rid: i64, idx: usize) {
        let remove_entry = match self.rowid_index.get_mut(&rid) {
            Some(e) => e.remove_idx(idx),
            None => false,
        };
        if remove_entry {
            self.rowid_index.remove(&rid);
        }
    }

    fn rebuild_rowid_index(&mut self) {
        let mut new_idx: HashMap<i64, RowIdEntry> = HashMap::with_capacity(self.table.rows.len());
        let mut new_uid_idx: HashMap<u64, usize> = HashMap::with_capacity(self.row_uids.len());
        for (pos, row) in self.table.rows.iter().enumerate() {
            if let Some(rid) = row.get("_rowid").and_then(|v| v.as_i64()) {
                new_idx
                    .entry(rid)
                    .and_modify(|e| e.push(pos))
                    .or_insert(RowIdEntry::One(pos));
            }
            if let Some(&uid) = self.row_uids.get(pos) {
                new_uid_idx.insert(uid, pos);
            }
        }
        self.rowid_index = new_idx;
        self.uid_index = new_uid_idx;
    }

    fn dec_pk_all(&mut self, pk_cols: &[String], row: &BTreeMap<String, JsonValue>) {
        for pk_col in pk_cols {
            let val = row.get(pk_col).unwrap_or(&JsonValue::Null);
            if let Some(key) = PkKey::from_json(val)
                && let Some(col_map) = self.pk_counts.get_mut(pk_col)
                && let Some(cnt) = col_map.get_mut(&key)
            {
                if *cnt <= 1 {
                    col_map.remove(&key);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }

    fn inc_pk_all(&mut self, pk_cols: &[String], row: &BTreeMap<String, JsonValue>) {
        for pk_col in pk_cols {
            let val = row.get(pk_col).unwrap_or(&JsonValue::Null);
            if let Some(key) = PkKey::from_json(val) {
                *self
                    .pk_counts
                    .entry(pk_col.clone())
                    .or_default()
                    .entry(key)
                    .or_insert(0) += 1;
            }
        }
    }

    /// Validate a batch of rows against NOT NULL / PRIMARY KEY constraints in O(batch_len) time
    /// without mutating `self`. Returns the prepared rows (with defaults + `_rowid`) and new `next_rowid`.
    /// Preserves any explicit `_rowid` verbatim and always appends on apply.
    pub fn prepare_insert_batch(
        &self,
        rows: Vec<BTreeMap<String, JsonValue>>,
    ) -> Result<(Vec<BTreeMap<String, JsonValue>>, u64)> {
        self.prepare_insert_batch_cancellable(rows, || Ok(()))
    }

    pub fn prepare_insert_batch_cancellable(
        &self,
        rows: Vec<BTreeMap<String, JsonValue>>,
        mut check_cancel: impl FnMut() -> Result<()>,
    ) -> Result<(Vec<BTreeMap<String, JsonValue>>, u64)> {
        let mut prepared = Vec::with_capacity(rows.len());
        let mut next_rowid = self.table.next_rowid.max(1);
        let mut batch_pks: HashMap<String, HashSet<PkKey>> = HashMap::new();
        let strict_temporal = crate::cluster::apply_level::apply_semantics_at_least_forwarded(
            crate::cluster::apply_level::LEVEL_STRICT_TEMPORAL_VALUES,
        );
        let allow_wall_clock = crate::cluster::apply_level::forwarded_apply_level().is_none();
        let mut stmt_now_ns: Option<i128> = None;
        for (idx, mut row) in rows.into_iter().enumerate() {
            if idx & 63 == 0 {
                check_cancel()?;
            }
            for col in &self.table.columns {
                if strict_temporal
                    && let Some(cur) = row.get(&col.name)
                    && let Some(norm) =
                        crate::storage::custom_tables::validate_and_normalize_temporal_value_for_type_name_at(
                            &col.name,
                            &col.col_type,
                            cur,
                            allow_wall_clock,
                            &mut stmt_now_ns,
                        )?
                {
                    row.insert(col.name.clone(), norm);
                }
                let val = row.get(&col.name).unwrap_or(&JsonValue::Null);
                if (col.not_null || col.primary_key) && matches!(val, JsonValue::Null) {
                    return Err(DbError::InvalidArgument(format!(
                        "NOT NULL / PRIMARY KEY constraint violated on '{}.{}'",
                        self.table.name, col.name
                    )));
                }
                if col.primary_key
                    && let Some(key) = PkKey::from_json(val)
                {
                    let exists_in_table = self.pk_count(&col.name, &key) > 0;
                    let exists_in_batch = batch_pks
                        .get(&col.name)
                        .is_some_and(|s| s.contains(&key));
                    if exists_in_table || exists_in_batch {
                        return Err(DbError::InvalidArgument(format!(
                            "UNIQUE / PRIMARY KEY constraint violated on '{}.{}' = {}",
                            self.table.name,
                            col.name,
                            val.to_canonical_string()
                        )));
                    }
                    batch_pks.entry(col.name.clone()).or_default().insert(key);
                }
            }
            for col in &self.table.columns {
                row.entry(col.name.clone()).or_insert(JsonValue::Null);
            }
            if !row.contains_key("_rowid") {
                row.insert("_rowid".into(), JsonValue::Int(next_rowid as i64));
                next_rowid = next_rowid.saturating_add(1);
            } else {
                next_rowid = next_rowid.saturating_add(1);
            }
            prepared.push(row);
        }
        check_cancel()?;
        Ok((prepared, next_rowid))
    }

    pub fn apply_insert_rows(
        &mut self,
        rows: Vec<BTreeMap<String, JsonValue>>,
        next_rowid: u64,
        updated_ns: u64,
        wal_lsn: u64,
    ) {
        let pk_cols = self.pk_cols();
        for mut row in rows {
            let rid_opt = match row.get("_rowid").and_then(|v| v.as_i64()) {
                Some(r) => Some(r),
                None => {
                    if row.contains_key("_rowid") {
                        // Preserve explicit non-integer `_rowid` verbatim.
                        None
                    } else {
                        let r = self.table.next_rowid.max(1) as i64;
                        self.table.next_rowid = self.table.next_rowid.max(1).saturating_add(1);
                        row.insert("_rowid".into(), JsonValue::Int(r));
                        Some(r)
                    }
                }
            };
            // Always append (never overwrite an existing row that shares `_rowid`).
            let idx = self.table.rows.len();
            if !pk_cols.is_empty() {
                self.inc_pk_all(&pk_cols, &row);
            }
            self.table.rows.push(row);
            let uid = alloc_live_row_uid();
            self.row_uids.push(uid);
            self.uid_index.insert(uid, idx);
            if let Some(rid) = rid_opt {
                self.rowid_insert(rid, idx);
            }
        }
        self.table.next_rowid = self.table.next_rowid.max(next_rowid);
        self.table.updated_ns = self.table.updated_ns.max(updated_ns);
        if wal_lsn > 0 {
            self.table.last_wal_lsn = self.table.last_wal_lsn.max(wal_lsn);
        }
    }

    pub fn apply_update_rows(
        &mut self,
        updates: Vec<(i64, BTreeMap<String, JsonValue>)>,
        positions: Option<&[usize]>,
        updated_ns: u64,
        wal_lsn: u64,
    ) {
        let pk_cols = self.pk_cols();
        for (i, (rid, mut new_row)) in updates.into_iter().enumerate() {
            let target_idx = match positions.and_then(|p| p.get(i).copied()) {
                Some(pos) if pos < self.table.rows.len() => Some(pos),
                Some(_) => None,
                None => self.rowid_unique(rid),
            };
            if let Some(idx) = target_idx {
                let old_rid = self.table.rows[idx].get("_rowid").and_then(|v| v.as_i64());
                if !new_row.contains_key("_rowid") {
                    if let Some(orig) = old_rid {
                        new_row.insert("_rowid".into(), JsonValue::Int(orig));
                    } else {
                        new_row.insert("_rowid".into(), JsonValue::Int(rid));
                    }
                }
                let new_rid = new_row.get("_rowid").and_then(|v| v.as_i64());
                if !pk_cols.is_empty() {
                    let old_row = std::mem::replace(&mut self.table.rows[idx], new_row);
                    self.dec_pk_all(&pk_cols, &old_row);
                    let inserted_row = &self.table.rows[idx];
                    // Clone only PK updates via temporary borrow split.
                    let inc_row = inserted_row.clone();
                    self.inc_pk_all(&pk_cols, &inc_row);
                } else {
                    self.table.rows[idx] = new_row;
                }
                if old_rid != new_rid {
                    if let Some(or) = old_rid {
                        self.rowid_remove(or, idx);
                    }
                    if let Some(nr) = new_rid {
                        self.rowid_insert(nr, idx);
                    }
                }
            } else if positions.is_none() && !self.rowid_index.contains_key(&rid) {
                new_row
                    .entry("_rowid".into())
                    .or_insert_with(|| JsonValue::Int(rid));
                let new_rid = new_row.get("_rowid").and_then(|v| v.as_i64());
                let idx = self.table.rows.len();
                if !pk_cols.is_empty() {
                    self.inc_pk_all(&pk_cols, &new_row);
                }
                self.table.rows.push(new_row);
                let uid = alloc_live_row_uid();
                self.row_uids.push(uid);
                self.uid_index.insert(uid, idx);
                if let Some(nr) = new_rid {
                    self.rowid_insert(nr, idx);
                }
            }
        }
        self.table.updated_ns = self.table.updated_ns.max(updated_ns);
        if wal_lsn > 0 {
            self.table.last_wal_lsn = self.table.last_wal_lsn.max(wal_lsn);
        }
    }

    pub fn apply_delete_rows(
        &mut self,
        rowids: &[i64],
        positions: Option<&[usize]>,
        updated_ns: u64,
        wal_lsn: u64,
    ) {
        let pk_cols = self.pk_cols();
        if let Some(pos_list) = positions {
            if !pos_list.is_empty() {
                if pos_list.len() == 1 && pos_list[0] + 1 == self.table.rows.len() {
                    if let Some(old_row) = self.table.rows.pop() {
                        if let Some(old_uid) = self.row_uids.pop() {
                            self.uid_index.remove(&old_uid);
                        }
                        if let Some(old_rid) = old_row.get("_rowid").and_then(|v| v.as_i64()) {
                            self.rowid_remove(old_rid, pos_list[0]);
                        }
                        if !pk_cols.is_empty() {
                            self.dec_pk_all(&pk_cols, &old_row);
                        }
                    }
                } else {
                    let to_del: HashSet<usize> = pos_list.iter().copied().collect();
                    let cap = self.table.rows.len().saturating_sub(to_del.len());
                    let mut kept = Vec::with_capacity(cap);
                    let mut kept_uids = Vec::with_capacity(cap);
                    let old_rows = std::mem::take(&mut self.table.rows);
                    let old_uids = std::mem::take(&mut self.row_uids);
                    for (pos, (row, uid)) in old_rows.into_iter().zip(old_uids).enumerate() {
                        if to_del.contains(&pos) {
                            if !pk_cols.is_empty() {
                                self.dec_pk_all(&pk_cols, &row);
                            }
                        } else {
                            kept.push(row);
                            kept_uids.push(uid);
                        }
                    }
                    self.table.rows = kept;
                    self.row_uids = kept_uids;
                    self.rebuild_rowid_index();
                }
            }
        } else if !rowids.is_empty() {
            if rowids.len() == 1
                && let Some(idx) = self.rowid_unique(rowids[0])
                && idx + 1 == self.table.rows.len()
            {
                if let Some(old_row) = self.table.rows.pop() {
                    if let Some(old_uid) = self.row_uids.pop() {
                        self.uid_index.remove(&old_uid);
                    }
                    self.rowid_remove(rowids[0], idx);
                    if !pk_cols.is_empty() {
                        self.dec_pk_all(&pk_cols, &old_row);
                    }
                }
            } else {
                let to_del: HashSet<i64> = rowids.iter().copied().collect();
                let cap = self.table.rows.len().saturating_sub(to_del.len());
                let mut kept = Vec::with_capacity(cap);
                let mut kept_uids = Vec::with_capacity(cap);
                let old_rows = std::mem::take(&mut self.table.rows);
                let old_uids = std::mem::take(&mut self.row_uids);
                for (row, uid) in old_rows.into_iter().zip(old_uids) {
                    let rid_opt = row.get("_rowid").and_then(|v| v.as_i64());
                    if rid_opt.is_some_and(|rid| to_del.contains(&rid)) {
                        if !pk_cols.is_empty() {
                            self.dec_pk_all(&pk_cols, &row);
                        }
                    } else {
                        kept.push(row);
                        kept_uids.push(uid);
                    }
                }
                self.table.rows = kept;
                self.row_uids = kept_uids;
                self.rebuild_rowid_index();
            }
        }
        self.table.updated_ns = self.table.updated_ns.max(updated_ns);
        if wal_lsn > 0 {
            self.table.last_wal_lsn = self.table.last_wal_lsn.max(wal_lsn);
        }
    }

    pub fn apply_truncate(&mut self, updated_ns: u64, wal_lsn: u64) {
        self.table.rows.clear();
        self.row_uids.clear();
        self.rowid_index.clear();
        self.uid_index.clear();
        self.pk_counts.clear();
        self.table.updated_ns = self.table.updated_ns.max(updated_ns);
        if wal_lsn > 0 {
            self.table.last_wal_lsn = self.table.last_wal_lsn.max(wal_lsn);
        }
    }

    pub fn apply_alter_add_column(&mut self, col: ColumnDef, updated_ns: u64, wal_lsn: u64) {
        if !self.table.columns.iter().any(|c| c.name == col.name) {
            for r in &mut self.table.rows {
                r.entry(col.name.clone()).or_insert(JsonValue::Null);
            }
            self.table.columns.push(col);
        }
        self.table.updated_ns = self.table.updated_ns.max(updated_ns);
        if wal_lsn > 0 {
            self.table.last_wal_lsn = self.table.last_wal_lsn.max(wal_lsn);
        }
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

/// Stable row identity inside an active transaction, decoupling staged inserts from committed
/// rows and remaining invariant under concurrent autocommit deletes, row shifts, `_rowid`
/// mutations, and duplicate or non-integer `_rowid` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxRowKey {
    /// Committed row identified by its stable in-memory `row_uid` in `LiveUserTable`.
    Committed(u64),
    /// Row inserted earlier in the same transaction (tx-local monotonic ID).
    Staged(u64),
}

#[derive(Debug, Clone)]
pub struct TxInsertEntry {
    pub local_id: u64,
    /// `true` when `_rowid` was auto-assigned rather than explicitly supplied by the caller.
    pub auto_rowid: bool,
    pub row: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone)]
pub struct TxUpdateEntry {
    pub target: TxRowKey,
    pub orig_rid: i64,
    pub rowid_modified: bool,
    pub row: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone)]
pub struct TxDeleteEntry {
    pub target: TxRowKey,
    pub orig_rid: i64,
}

/// In-memory transactional delta recorded in `TransactionState::deltas` and lowered to
/// `UserTableDeltaOp` at `COMMIT`.
#[derive(Debug, Clone)]
pub enum TxDelta {
    CreateTable {
        table: String,
        columns: Vec<ColumnDef>,
        created_ns: u64,
    },
    AlterAddColumn {
        table: String,
        column: ColumnDef,
    },
    DropTable {
        table: String,
    },
    TruncateTable {
        table: String,
    },
    InsertRows {
        table: String,
        rows: Vec<TxInsertEntry>,
    },
    UpdateRows {
        table: String,
        rows: Vec<TxUpdateEntry>,
    },
    DeleteRows {
        table: String,
        rows: Vec<TxDeleteEntry>,
    },
}

/// O(delta) per-table transaction staging overlay (never clones unmodified committed rows).
#[derive(Debug, Clone)]
pub struct StagedTableOverlay {
    /// `Some(None)` = dropped in this tx; `Some(Some(tbl))` = created fresh in this tx
    /// (with rows tracked in `inserted_rows`); `None` = pre-existing committed table.
    pub created_or_dropped: Option<Option<UserTable>>,
    pub truncated: bool,
    pub added_columns: Vec<ColumnDef>,
    pub next_rowid: Option<u64>,
    pub next_local_id: u64,
    /// Staged inserts keyed by tx-local `local_id` (never by `_rowid`).
    pub inserted_rows: BTreeMap<u64, BTreeMap<String, JsonValue>>,
    /// Updates to committed rows keyed by `TxRowKey`.
    pub updated_rows: HashMap<TxRowKey, BTreeMap<String, JsonValue>>,
    /// Deletes of committed rows keyed by `TxRowKey`.
    pub deleted_rows: HashSet<TxRowKey>,
    /// Per-PK-column added counts: `col_name -> (PkKey -> count)`.
    pub(crate) added_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
    /// Per-PK-column removed counts: `col_name -> (PkKey -> count)`.
    pub(crate) removed_pk_counts: HashMap<String, HashMap<PkKey, usize>>,
}

impl StagedTableOverlay {
    pub fn new_for_existing() -> Self {
        Self {
            created_or_dropped: None,
            truncated: false,
            added_columns: Vec::new(),
            next_rowid: None,
            next_local_id: 0,
            inserted_rows: BTreeMap::new(),
            updated_rows: HashMap::new(),
            deleted_rows: HashSet::new(),
            added_pk_counts: HashMap::new(),
            removed_pk_counts: HashMap::new(),
        }
    }

    pub fn new_created(mut tbl: UserTable) -> Self {
        let mut ov = Self::new_for_existing();
        let initial_rows = std::mem::take(&mut tbl.rows);
        ov.next_rowid = Some(tbl.next_rowid.max(1));
        let pk_cols: Vec<String> = tbl
            .columns
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.clone())
            .collect();
        for mut row in initial_rows {
            if !row.contains_key("_rowid") {
                let r = ov.next_rowid.unwrap_or(1) as i64;
                ov.next_rowid = Some((r as u64).saturating_add(1));
                row.insert("_rowid".into(), JsonValue::Int(r));
            }
            ov.inc_added_pk_all(&pk_cols, &row);
            let local_id = ov.next_local_id;
            ov.next_local_id = ov.next_local_id.saturating_add(1);
            ov.inserted_rows.insert(local_id, row);
        }
        ov.created_or_dropped = Some(Some(tbl));
        ov
    }

    pub fn new_dropped() -> Self {
        let mut ov = Self::new_for_existing();
        ov.created_or_dropped = Some(None);
        ov
    }

    #[inline]
    pub fn is_dropped(&self) -> bool {
        matches!(self.created_or_dropped, Some(None))
    }

    #[inline]
    pub fn ignores_committed_rows(&self) -> bool {
        self.truncated || self.created_or_dropped.is_some()
    }

    pub fn effective_columns(&self, committed: Option<&[ColumnDef]>) -> Option<Vec<ColumnDef>> {
        let mut cols = match &self.created_or_dropped {
            Some(None) => return None,
            Some(Some(tbl)) => tbl.columns.clone(),
            None => committed?.to_vec(),
        };
        for c in &self.added_columns {
            if !cols.iter().any(|existing| existing.name == c.name) {
                cols.push(c.clone());
            }
        }
        Some(cols)
    }

    fn effective_pk_cols(&self, committed: Option<&LiveUserTable>) -> Vec<String> {
        let committed_cols = committed.map(|c| c.table.columns.as_slice());
        self.effective_columns(committed_cols)
            .unwrap_or_default()
            .into_iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name)
            .collect()
    }

    fn effective_pk_count(
        &self,
        pk_col: &str,
        pk_key: &PkKey,
        committed: Option<&LiveUserTable>,
    ) -> usize {
        let base = if self.ignores_committed_rows() {
            0
        } else {
            committed.map_or(0, |c| c.pk_count(pk_col, pk_key))
        };
        let rem = self
            .removed_pk_counts
            .get(pk_col)
            .and_then(|m| m.get(pk_key))
            .copied()
            .unwrap_or(0);
        let add = self
            .added_pk_counts
            .get(pk_col)
            .and_then(|m| m.get(pk_key))
            .copied()
            .unwrap_or(0);
        base.saturating_sub(rem).saturating_add(add)
    }

    fn dec_added_pk_all(&mut self, pk_cols: &[String], row: &BTreeMap<String, JsonValue>) {
        for pk_col in pk_cols {
            let val = row.get(pk_col).unwrap_or(&JsonValue::Null);
            if let Some(key) = PkKey::from_json(val)
                && let Some(col_map) = self.added_pk_counts.get_mut(pk_col)
                && let Some(cnt) = col_map.get_mut(&key)
            {
                if *cnt <= 1 {
                    col_map.remove(&key);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }

    fn inc_added_pk_all(&mut self, pk_cols: &[String], row: &BTreeMap<String, JsonValue>) {
        for pk_col in pk_cols {
            let val = row.get(pk_col).unwrap_or(&JsonValue::Null);
            if let Some(key) = PkKey::from_json(val) {
                *self
                    .added_pk_counts
                    .entry(pk_col.clone())
                    .or_default()
                    .entry(key)
                    .or_insert(0) += 1;
            }
        }
    }

    fn inc_removed_pk_all(&mut self, pk_cols: &[String], row: &BTreeMap<String, JsonValue>) {
        for pk_col in pk_cols {
            let val = row.get(pk_col).unwrap_or(&JsonValue::Null);
            if let Some(key) = PkKey::from_json(val) {
                *self
                    .removed_pk_counts
                    .entry(pk_col.clone())
                    .or_default()
                    .entry(key)
                    .or_insert(0) += 1;
            }
        }
    }

    fn lookup_committed_row(
        committed: Option<&LiveUserTable>,
        key: TxRowKey,
    ) -> Option<&BTreeMap<String, JsonValue>> {
        let c = committed?;
        match key {
            TxRowKey::Committed(uid) => c.uid_pos(uid).and_then(|idx| c.table.rows.get(idx)),
            TxRowKey::Staged(_) => None,
        }
    }

    /// Validate and stage an `INSERT` batch in O(batch_len) time without cloning committed rows
    /// or mutating committed `next_rowid` (so rollbacks and savepoint rollbacks never leak
    /// rowid numbers). Auto-assigned `_rowid` values receive provisional values for intra-tx
    /// visibility and finalize from committed `next_rowid` at `COMMIT`; explicit `_rowid` values
    /// are preserved verbatim and always advance `next_rowid` by 1.
    pub fn stage_insert(
        &mut self,
        committed: Option<&LiveUserTable>,
        table_name: &str,
        rows: Vec<BTreeMap<String, JsonValue>>,
    ) -> Result<Vec<TxInsertEntry>> {
        self.stage_insert_cancellable(committed, table_name, rows, || Ok(()))
    }

    pub fn stage_insert_cancellable(
        &mut self,
        committed: Option<&LiveUserTable>,
        table_name: &str,
        rows: Vec<BTreeMap<String, JsonValue>>,
        mut check_cancel: impl FnMut() -> Result<()>,
    ) -> Result<Vec<TxInsertEntry>> {
        let cols = self
            .effective_columns(committed.map(|c| c.table.columns.as_slice()))
            .ok_or_else(|| DbError::NotFound(format!("table '{table_name}' not found")))?;
        let mut next_rowid = if self.created_or_dropped.is_some() {
            self.next_rowid.unwrap_or(1)
        } else {
            let comm_next = committed.map_or(1, |c| c.table.next_rowid).max(1);
            self.next_rowid.unwrap_or(comm_next).max(comm_next)
        }
        .max(1);
        let mut prepared = Vec::with_capacity(rows.len());
        let mut batch_pks: HashMap<String, HashSet<PkKey>> = HashMap::new();
        let strict_temporal = crate::cluster::apply_level::apply_semantics_at_least_forwarded(
            crate::cluster::apply_level::LEVEL_STRICT_TEMPORAL_VALUES,
        );
        let allow_wall_clock = crate::cluster::apply_level::forwarded_apply_level().is_none();
        let mut stmt_now_ns: Option<i128> = None;
        for (idx, mut row) in rows.into_iter().enumerate() {
            if idx & 63 == 0 {
                check_cancel()?;
            }
            for col in &cols {
                if strict_temporal
                    && let Some(cur) = row.get(&col.name)
                    && let Some(norm) =
                        crate::storage::custom_tables::validate_and_normalize_temporal_value_for_type_name_at(
                            &col.name,
                            &col.col_type,
                            cur,
                            allow_wall_clock,
                            &mut stmt_now_ns,
                        )?
                {
                    row.insert(col.name.clone(), norm);
                }
                let val = row.get(&col.name).unwrap_or(&JsonValue::Null);
                if (col.not_null || col.primary_key) && matches!(val, JsonValue::Null) {
                    return Err(DbError::InvalidArgument(format!(
                        "NOT NULL / PRIMARY KEY constraint violated on '{table_name}.{}'",
                        col.name
                    )));
                }
                if col.primary_key
                    && let Some(key) = PkKey::from_json(val)
                {
                    let in_overlay = self.effective_pk_count(&col.name, &key, committed) > 0;
                    let in_batch = batch_pks
                        .get(&col.name)
                        .is_some_and(|s| s.contains(&key));
                    if in_overlay || in_batch {
                        return Err(DbError::InvalidArgument(format!(
                            "UNIQUE / PRIMARY KEY constraint violated on '{table_name}.{}' = {}",
                            col.name,
                            val.to_canonical_string()
                        )));
                    }
                    batch_pks.entry(col.name.clone()).or_default().insert(key);
                }
            }
            for col in &cols {
                row.entry(col.name.clone()).or_insert(JsonValue::Null);
            }
            let auto_rowid = !row.contains_key("_rowid");
            if auto_rowid {
                row.insert("_rowid".into(), JsonValue::Int(next_rowid as i64));
            }
            next_rowid = next_rowid.saturating_add(1);
            prepared.push((auto_rowid, row));
        }
        check_cancel()?;
        let pk_cols: Vec<String> = cols
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.clone())
            .collect();
        let mut out = Vec::with_capacity(prepared.len());
        for (auto_rowid, row) in prepared {
            let local_id = self.next_local_id;
            self.next_local_id = self.next_local_id.saturating_add(1);
            if !pk_cols.is_empty() {
                self.inc_added_pk_all(&pk_cols, &row);
            }
            self.inserted_rows.insert(local_id, row.clone());
            out.push(TxInsertEntry {
                local_id,
                auto_rowid,
                row,
            });
        }
        self.next_rowid = Some(next_rowid);
        Ok(out)
    }

    pub fn stage_update(&mut self, committed: Option<&LiveUserTable>, updates: &[TxUpdateEntry]) {
        let pk_cols = self.effective_pk_cols(committed);
        for upd in updates {
            let mut row = upd.row.clone();
            if !row.contains_key("_rowid") {
                row.insert("_rowid".into(), JsonValue::Int(upd.orig_rid));
            }
            match upd.target {
                TxRowKey::Staged(local_id) => {
                    if let Some(old) = self.inserted_rows.get(&local_id).cloned()
                        && !pk_cols.is_empty()
                    {
                        self.dec_added_pk_all(&pk_cols, &old);
                        self.inc_added_pk_all(&pk_cols, &row);
                    }
                    self.inserted_rows.insert(local_id, row);
                }
                key => {
                    if let Some(prev) = self.updated_rows.get(&key).cloned() {
                        if !pk_cols.is_empty() {
                            self.dec_added_pk_all(&pk_cols, &prev);
                            self.inc_added_pk_all(&pk_cols, &row);
                        }
                    } else if !pk_cols.is_empty() {
                        if !self.ignores_committed_rows()
                            && let Some(orig) = Self::lookup_committed_row(committed, key)
                        {
                            self.inc_removed_pk_all(&pk_cols, orig);
                        }
                        self.inc_added_pk_all(&pk_cols, &row);
                    }
                    self.updated_rows.insert(key, row);
                }
            }
        }
    }

    pub fn stage_delete(&mut self, committed: Option<&LiveUserTable>, deletes: &[TxDeleteEntry]) {
        let pk_cols = self.effective_pk_cols(committed);
        for del in deletes {
            match del.target {
                TxRowKey::Staged(local_id) => {
                    if let Some(old) = self.inserted_rows.remove(&local_id)
                        && !pk_cols.is_empty()
                    {
                        self.dec_added_pk_all(&pk_cols, &old);
                    }
                }
                key => {
                    if let Some(prev) = self.updated_rows.remove(&key) {
                        if !pk_cols.is_empty() {
                            self.dec_added_pk_all(&pk_cols, &prev);
                        }
                        self.deleted_rows.insert(key);
                    } else if self.deleted_rows.insert(key)
                        && !self.ignores_committed_rows()
                        && !pk_cols.is_empty()
                        && let Some(orig) = Self::lookup_committed_row(committed, key)
                    {
                        self.inc_removed_pk_all(&pk_cols, orig);
                    }
                }
            }
        }
    }

    pub fn stage_truncate(&mut self) {
        self.truncated = true;
        self.inserted_rows.clear();
        self.updated_rows.clear();
        self.deleted_rows.clear();
        self.added_pk_counts.clear();
        self.removed_pk_counts.clear();
    }

    pub fn stage_alter_add_column(
        &mut self,
        committed_cols: Option<&[ColumnDef]>,
        col: ColumnDef,
    ) -> Result<bool> {
        let existing = self
            .effective_columns(committed_cols)
            .ok_or_else(|| DbError::NotFound("table not found".into()))?;
        if existing.iter().any(|c| c.name == col.name) {
            return Ok(false);
        }
        for r in self.inserted_rows.values_mut() {
            r.entry(col.name.clone()).or_insert(JsonValue::Null);
        }
        for r in self.updated_rows.values_mut() {
            r.entry(col.name.clone()).or_insert(JsonValue::Null);
        }
        self.added_columns.push(col);
        Ok(true)
    }

    /// Materialize the effective table visible to the owning transaction along with the
    /// `TxRowKey` corresponding to each returned row (for collision-free UPDATE / DELETE).
    pub fn materialize_over_with_keys(
        &self,
        committed: Option<&LiveUserTable>,
    ) -> Option<(UserTable, Vec<TxRowKey>)> {
        let mut base = match &self.created_or_dropped {
            Some(None) => return None,
            Some(Some(tbl)) => tbl.clone(),
            None => committed?.table.clone(),
        };
        let mut keys = Vec::new();
        if self.truncated || self.created_or_dropped.is_some() {
            base.rows.clear();
        } else if let Some(comm) = committed {
            let mut merged = Vec::with_capacity(base.rows.len());
            keys.reserve(base.rows.len() + self.inserted_rows.len());
            for (idx, row) in base.rows.drain(..).enumerate() {
                let uid = comm
                    .row_uid_at(idx)
                    .expect("LiveUserTable::row_uids invariant matches rows.len()");
                let key = TxRowKey::Committed(uid);
                if self.deleted_rows.contains(&key) {
                    continue;
                }
                if let Some(upd) = self.updated_rows.get(&key) {
                    merged.push(upd.clone());
                } else {
                    merged.push(row);
                }
                keys.push(key);
            }
            base.rows = merged;
        }
        for (&local_id, row) in &self.inserted_rows {
            base.rows.push(row.clone());
            keys.push(TxRowKey::Staged(local_id));
        }
        for col in &self.added_columns {
            if !base.columns.iter().any(|c| c.name == col.name) {
                for r in &mut base.rows {
                    r.entry(col.name.clone()).or_insert(JsonValue::Null);
                }
                base.columns.push(col.clone());
            }
        }
        if let Some(next_rid) = self.next_rowid {
            base.next_rowid = base.next_rowid.max(next_rid);
        }
        Some((base, keys))
    }

    /// Materialize the effective table visible to the owning transaction against a live cached
    /// table (preserving exact `row_uid` matching for staged updates and deletes).
    pub fn materialize_over_live(&self, committed: Option<&LiveUserTable>) -> Option<UserTable> {
        self.materialize_over_with_keys(committed)
            .map(|(tbl, _)| tbl)
    }

    /// Materialize the effective table visible to the owning transaction (for `SELECT`, etc.).
    pub fn materialize_over(&self, committed: Option<&UserTable>) -> Option<UserTable> {
        let live = committed.map(|t| LiveUserTable::from_user_table(t.clone()));
        self.materialize_over_live(live.as_ref())
    }
}

/// Active ACID Transaction state with O(delta) copy-on-write isolation and `SAVEPOINT` stack.
#[derive(Debug, Clone)]
pub struct TransactionState {
    pub tx_id: u64,
    pub started_ns: u64,
    /// `true` when started with `BEGIN READ ONLY` / `START TRANSACTION READ ONLY` (rejects writes).
    pub read_only: bool,
    /// Per-table O(delta) overlays isolated to this transaction until `COMMIT`.
    pub overlays: HashMap<String, StagedTableOverlay>,
    /// Ordered list of in-memory transaction deltas lowered to O(1) WAL records at `COMMIT`.
    pub deltas: Vec<TxDelta>,
    /// Stack of `(savepoint_name, delta_len, overlays_snapshot)` for `ROLLBACK TO SAVEPOINT`.
    pub savepoints: Vec<(String, usize, HashMap<String, StagedTableOverlay>)>,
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
            overlays: HashMap::new(),
            deltas: Vec::new(),
            savepoints: Vec::new(),
        }
    }

    #[inline]
    pub fn has_writes(&self) -> bool {
        !self.deltas.is_empty()
    }

    pub fn savepoint(&mut self, name: &str) {
        self.savepoints.push((
            name.to_ascii_lowercase(),
            self.deltas.len(),
            self.overlays.clone(),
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
            let delta_len = self.savepoints[pos].1;
            let ov = self.savepoints[pos].2.clone();
            self.deltas.truncate(delta_len);
            self.overlays = ov;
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

        let committed = LiveUserTable::from_user_table(tbl);
        let mut tx = TransactionState::new(1);
        let mut r_pre = BTreeMap::new();
        r_pre.insert("id".into(), JsonValue::Int(2));
        r_pre.insert("name".into(), JsonValue::String("Beta".into()));
        let ov = tx
            .overlays
            .entry("agents".into())
            .or_insert_with(StagedTableOverlay::new_for_existing);
        let pre_rows = ov
            .stage_insert(Some(&committed), "agents", vec![r_pre])
            .unwrap();
        tx.deltas.push(TxDelta::InsertRows {
            table: "agents".into(),
            rows: pre_rows,
        });
        assert_eq!(
            tx.overlays["agents"]
                .materialize_over_live(Some(&committed))
                .unwrap()
                .rows
                .len(),
            2
        );
        tx.savepoint("sp1");

        let mut r_post = BTreeMap::new();
        r_post.insert("id".into(), JsonValue::Int(3));
        r_post.insert("name".into(), JsonValue::String("Gamma".into()));
        let ov = tx.overlays.get_mut("agents").unwrap();
        let post_rows = ov
            .stage_insert(Some(&committed), "agents", vec![r_post])
            .unwrap();
        tx.deltas.push(TxDelta::InsertRows {
            table: "agents".into(),
            rows: post_rows,
        });
        assert_eq!(
            tx.overlays["agents"]
                .materialize_over_live(Some(&committed))
                .unwrap()
                .rows
                .len(),
            3
        );
        tx.rollback_to_savepoint("sp1").unwrap();
        assert_eq!(tx.deltas.len(), 1);
        let after_rb = tx.overlays["agents"]
            .materialize_over_live(Some(&committed))
            .unwrap();
        assert_eq!(after_rb.rows.len(), 2);
        let ids: Vec<i64> = after_rb
            .rows
            .iter()
            .filter_map(|r| r.get("id").and_then(|v| v.as_i64()))
            .collect();
        assert_eq!(ids, vec![1, 2]);
    }

    #[test]
    fn test_pk_key_matches_json_value_equality() {
        // 0.0 == -0.0
        assert_eq!(
            PkKey::from_json(&JsonValue::Float(0.0)),
            PkKey::from_json(&JsonValue::Float(-0.0))
        );
        // NaN never equals anything
        assert_eq!(PkKey::from_json(&JsonValue::Float(f64::NAN)), None);
        // +Inf and -Inf remain distinct and self-equal
        let pinf = PkKey::from_json(&JsonValue::Float(f64::INFINITY));
        let ninf = PkKey::from_json(&JsonValue::Float(f64::NEG_INFINITY));
        assert!(pinf.is_some());
        assert!(ninf.is_some());
        assert_ne!(pinf, ninf);
        assert_ne!(pinf, PkKey::from_json(&JsonValue::Null));
        // Int and Float remain distinct
        assert_ne!(
            PkKey::from_json(&JsonValue::Int(1)),
            PkKey::from_json(&JsonValue::Float(1.0))
        );

        let tbl = UserTable::new(
            "floats".into(),
            vec![ColumnDef {
                name: "k".into(),
                col_type: "FLOAT".into(),
                primary_key: true,
                not_null: true,
            }],
        );
        let mut live = LiveUserTable::from_user_table(tbl);
        let (rows, nxt) = live
            .prepare_insert_batch(vec![BTreeMap::from([("k".into(), JsonValue::Float(0.0))])])
            .unwrap();
        live.apply_insert_rows(rows, nxt, 1, 1);
        // -0.0 must be rejected as duplicate of 0.0.
        assert!(
            live.prepare_insert_batch(vec![BTreeMap::from([(
                "k".into(),
                JsonValue::Float(-0.0)
            )])])
            .is_err()
        );
        // NaN, NaN, +Inf, -Inf must all be accepted; duplicate +Inf rejected.
        for v in [f64::NAN, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let (rows, nxt) = live
                .prepare_insert_batch(vec![BTreeMap::from([("k".into(), JsonValue::Float(v))])])
                .unwrap();
            live.apply_insert_rows(rows, nxt, 2, 2);
        }
        assert!(
            live.prepare_insert_batch(vec![BTreeMap::from([(
                "k".into(),
                JsonValue::Float(f64::INFINITY)
            )])])
            .is_err()
        );
    }

    #[test]
    fn test_composite_pk_columns_validated_independently() {
        let tbl = UserTable::new(
            "pair".into(),
            vec![
                ColumnDef {
                    name: "a".into(),
                    col_type: "INT".into(),
                    primary_key: true,
                    not_null: true,
                },
                ColumnDef {
                    name: "b".into(),
                    col_type: "INT".into(),
                    primary_key: true,
                    not_null: true,
                },
            ],
        );
        let mut live = LiveUserTable::from_user_table(tbl);
        let (rows, nxt) = live
            .prepare_insert_batch(vec![BTreeMap::from([
                ("a".into(), JsonValue::Int(5)),
                ("b".into(), JsonValue::Int(5)),
            ])])
            .unwrap();
        live.apply_insert_rows(rows, nxt, 1, 1);
        let (rows, nxt) = live
            .prepare_insert_batch(vec![BTreeMap::from([
                ("a".into(), JsonValue::Int(1)),
                ("b".into(), JsonValue::Int(10)),
            ])])
            .unwrap();
        live.apply_insert_rows(rows, nxt, 2, 2);
        let (rows, nxt) = live
            .prepare_insert_batch(vec![BTreeMap::from([
                ("a".into(), JsonValue::Int(2)),
                ("b".into(), JsonValue::Int(1)),
            ])])
            .unwrap();
        live.apply_insert_rows(rows, nxt, 3, 3);
        assert!(
            live.prepare_insert_batch(vec![BTreeMap::from([
                ("a".into(), JsonValue::Int(3)),
                ("b".into(), JsonValue::Int(10)),
            ])])
            .is_err()
        );
    }

    #[test]
    fn test_user_table_wal_record_roundtrip() {
        let ops = vec![
            UserTableWalRecord::new(
                0,
                100,
                UserTableDeltaOp::CreateTable {
                    table: "big".into(),
                    columns: vec![ColumnDef {
                        name: "id".into(),
                        col_type: "INT".into(),
                        primary_key: true,
                        not_null: true,
                    }],
                    created_ns: 100,
                },
            ),
            UserTableWalRecord::new(
                7,
                101,
                UserTableDeltaOp::InsertRows {
                    table: "big".into(),
                    rows: vec![BTreeMap::from([
                        ("_rowid".into(), JsonValue::Int(1)),
                        ("id".into(), JsonValue::Int(42)),
                    ])],
                    next_rowid: 2,
                },
            ),
            UserTableWalRecord::new(
                7,
                102,
                UserTableDeltaOp::UpdateRows {
                    table: "big".into(),
                    rows: vec![(
                        1,
                        BTreeMap::from([
                            ("_rowid".into(), JsonValue::Int(1)),
                            ("id".into(), JsonValue::Int(43)),
                        ]),
                    )],
                    positions: None,
                },
            ),
            UserTableWalRecord::new(
                7,
                103,
                UserTableDeltaOp::UpdateRows {
                    table: "big".into(),
                    rows: vec![(
                        1,
                        BTreeMap::from([
                            ("_rowid".into(), JsonValue::Int(1)),
                            ("id".into(), JsonValue::Int(44)),
                        ]),
                    )],
                    positions: Some(vec![0]),
                },
            ),
            UserTableWalRecord::new(
                7,
                104,
                UserTableDeltaOp::DeleteRows {
                    table: "big".into(),
                    rowids: vec![1],
                    positions: None,
                },
            ),
            UserTableWalRecord::new(
                7,
                105,
                UserTableDeltaOp::DeleteRows {
                    table: "big".into(),
                    rowids: vec![1],
                    positions: Some(vec![2]),
                },
            ),
            UserTableWalRecord::new(7, 106, UserTableDeltaOp::CommitTx),
            UserTableWalRecord::new(8, 107, UserTableDeltaOp::RollbackTx),
            UserTableWalRecord::new(
                0,
                108,
                UserTableDeltaOp::InsertRows {
                    table: "big".into(),
                    rows: vec![BTreeMap::from([
                        ("_rowid".into(), JsonValue::Int(2)),
                        ("id".into(), JsonValue::Int(45)),
                    ])],
                    next_rowid: 3,
                },
            )
            .with_origin_lsn(9876),
        ];
        for rec in ops {
            let bytes = rec.encode_bin();
            let decoded = UserTableWalRecord::decode_bin(&bytes).unwrap();
            assert_eq!(decoded, rec);
        }
    }

    #[test]
    fn test_explicit_rowid_preserves_next_rowid_parity() {
        let cols = vec![ColumnDef {
            name: "id".into(),
            col_type: "INT".into(),
            primary_key: true,
            not_null: true,
        }];
        let mut live = LiveUserTable::from_user_table(UserTable::new("t".into(), cols));
        let (prep1, next1) = live
            .prepare_insert_batch(vec![BTreeMap::from([
                ("_rowid".into(), JsonValue::Int(1000)),
                ("id".into(), JsonValue::Int(5)),
            ])])
            .unwrap();
        assert_eq!(next1, 2);
        live.apply_insert_rows(prep1, next1, 10, 1);
        assert_eq!(live.table.next_rowid, 2);

        let (prep2, next2) = live
            .prepare_insert_batch(vec![BTreeMap::from([("id".into(), JsonValue::Int(6))])])
            .unwrap();
        assert_eq!(prep2[0].get("_rowid"), Some(&JsonValue::Int(2)));
        assert_eq!(next2, 3);
        live.apply_insert_rows(prep2, next2, 11, 2);
        assert_eq!(live.table.next_rowid, 3);

        // Reloading via from_user_table must not raise next_rowid to 1001.
        let reloaded = LiveUserTable::from_user_table(live.table.clone());
        assert_eq!(reloaded.table.next_rowid, 3);
    }
}

#[cfg(test)]
thread_local! {
    static USER_TABLE_SNAPSHOT_ENCODE_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_user_table_snapshot_encode_bytes() {
    USER_TABLE_SNAPSHOT_ENCODE_BYTES.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn get_user_table_snapshot_encode_bytes() -> u64 {
    USER_TABLE_SNAPSHOT_ENCODE_BYTES.with(|c| c.get())
}

#[cfg(test)]
fn add_user_table_snapshot_encode_bytes(n: usize) {
    USER_TABLE_SNAPSHOT_ENCODE_BYTES.with(|c| c.set(c.get().saturating_add(n as u64)));
}
