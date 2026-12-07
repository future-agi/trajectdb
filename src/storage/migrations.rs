//! Built-in SQL Schema Migration Store with BLAKE3 checksum drift detection,
//! atomic `<data_dir>/schema_migrations.json` persistence, Stateless S3
//! export/import, and a quote/comment-aware SQL statement splitter.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::codec::json::{self, JsonValue};
use crate::crypto::blake3;
use crate::error::{DbError, Result};
use crate::storage::custom_tables::atomic_write_bytes;

/// Persisted record of an applied SQL schema migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationRecord {
    pub version: String,
    pub name: String,
    pub checksum: String,
    pub applied_at_ns: u64,
    pub execution_ms: u64,
    pub statements_count: usize,
    pub status: String,
}

impl MigrationRecord {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("version".into(), JsonValue::String(self.version.clone()));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("checksum".into(), JsonValue::String(self.checksum.clone()));
        m.insert(
            "applied_at_ns".into(),
            JsonValue::Int(self.applied_at_ns as i64),
        );
        m.insert(
            "execution_ms".into(),
            JsonValue::Int(self.execution_ms as i64),
        );
        m.insert(
            "statements_count".into(),
            JsonValue::Int(self.statements_count as i64),
        );
        m.insert("status".into(), JsonValue::String(self.status.clone()));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let version = v
            .get("version")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DbError::Corruption("migration record missing version".into()))?
            .to_string();
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .unwrap_or(&version)
            .to_string();
        let checksum = v
            .get("checksum")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("migration record missing checksum".into()))?
            .to_string();
        let applied_at_ns = v
            .get("applied_at_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let execution_ms = v.get("execution_ms").and_then(|x| x.as_u64()).unwrap_or(0);
        let statements_count = v
            .get("statements_count")
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as usize;
        let status = v
            .get("status")
            .and_then(|x| x.as_str())
            .unwrap_or("applied")
            .to_string();
        Ok(Self {
            version,
            name,
            checksum,
            applied_at_ns,
            execution_ms,
            statements_count,
            status,
        })
    }
}

/// A `.sql` migration file discovered on disk, hashed with BLAKE3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredMigration {
    /// Unique migration version key (full file stem, e.g. `021_dashboard_attr_rollup`),
    /// so duplicate numeric prefixes like `021_a.sql` & `021_b.sql` never collide.
    pub version: String,
    /// Human-readable migration name (stem with leading numeric prefix stripped if present).
    pub name: String,
    pub path: PathBuf,
    pub sql: String,
    /// 64-char lowercase hex BLAKE3 digest of `sql`.
    pub checksum: String,
}

impl DiscoveredMigration {
    /// Extract the leading numeric version prefix (e.g. `"002"` from `"002_spans_v2"`),
    /// or the full `version` if there is no leading numeric prefix.
    pub fn version_prefix(&self) -> &str {
        extract_version_prefix(&self.version)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("version".into(), JsonValue::String(self.version.clone()));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "path".into(),
            JsonValue::String(self.path.display().to_string()),
        );
        m.insert("checksum".into(), JsonValue::String(self.checksum.clone()));
        JsonValue::Object(m)
    }
}

/// Checksum mismatch detected when an already-applied `.sql` file was edited on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationDrift {
    pub version: String,
    pub name: String,
    pub expected_checksum: String,
    pub actual_checksum: String,
}

impl MigrationDrift {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("version".into(), JsonValue::String(self.version.clone()));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "expected_checksum".into(),
            JsonValue::String(self.expected_checksum.clone()),
        );
        m.insert(
            "actual_checksum".into(),
            JsonValue::String(self.actual_checksum.clone()),
        );
        JsonValue::Object(m)
    }
}

/// Full comparison between persisted migration history and a directory of `.sql` files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPlan {
    pub applied: Vec<MigrationRecord>,
    pub pending: Vec<DiscoveredMigration>,
    pub drifted: Vec<MigrationDrift>,
}

/// Durable, crash-safe store for applied SQL schema migrations persisted
/// atomically to `<data_dir>/schema_migrations.json`.
pub struct MigrationStore {
    state_path: Option<PathBuf>,
    records: RwLock<BTreeMap<String, MigrationRecord>>,
}

impl MigrationStore {
    /// Open or initialize `<data_dir>/schema_migrations.json`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)?;
        let state_path = dir.join("schema_migrations.json");
        let records = if state_path.exists() {
            let raw = fs::read(&state_path)?;
            parse_state_bytes(&raw)?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            state_path: Some(state_path),
            records: RwLock::new(records),
        })
    }

    /// Create an ephemeral in-memory migration store (for unit tests / dry-run plans).
    pub fn in_memory() -> Self {
        Self {
            state_path: None,
            records: RwLock::new(BTreeMap::new()),
        }
    }

    /// List all applied migrations sorted numerically by leading version prefix
    /// (tie-breaking lexicographically by full stem for duplicate numeric prefixes).
    pub fn list_applied(&self) -> Result<Vec<MigrationRecord>> {
        let guard = self
            .records
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out: Vec<MigrationRecord> = guard.values().cloned().collect();
        out.sort_by(|a, b| compare_migration_versions(&a.version, &b.version));
        Ok(out)
    }

    /// Check whether `version` has already been applied.
    pub fn is_applied(&self, version: &str) -> Result<bool> {
        let guard = self
            .records
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.contains_key(version))
    }

    /// Fetch a single applied migration record by `version`.
    pub fn get_applied(&self, version: &str) -> Result<Option<MigrationRecord>> {
        let guard = self
            .records
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.get(version).cloned())
    }

    /// Record an applied migration and atomically persist `schema_migrations.json`.
    pub fn record_applied(&self, record: MigrationRecord) -> Result<()> {
        if record.version.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "migration record version must not be empty".into(),
            ));
        }
        let mut guard = self
            .records
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.insert(record.version.clone(), record);
        self.persist_locked(&guard)
    }

    /// Compare a migration directory against applied history, returning
    /// `(applied, pending, drifted)`.
    pub fn plan(&self, dir: &Path) -> Result<MigrationPlan> {
        let discovered = discover_migrations(dir)?;
        let guard = self
            .records
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut applied: Vec<MigrationRecord> = guard.values().cloned().collect();
        applied.sort_by(|a, b| compare_migration_versions(&a.version, &b.version));
        let mut pending = Vec::new();
        let mut drifted = Vec::new();
        for mig in discovered {
            if let Some(rec) = guard.get(&mig.version) {
                if rec.checksum != mig.checksum {
                    drifted.push(MigrationDrift {
                        version: mig.version,
                        name: mig.name,
                        expected_checksum: rec.checksum.clone(),
                        actual_checksum: mig.checksum,
                    });
                }
            } else {
                pending.push(mig);
            }
        }
        Ok(MigrationPlan {
            applied,
            pending,
            drifted,
        })
    }

    /// Validate that no previously applied migration file in `dir` has drifted.
    pub fn validate(&self, dir: &Path) -> Result<Vec<MigrationDrift>> {
        Ok(self.plan(dir)?.drifted)
    }

    /// Export migration history as deterministic JSON bytes (for Stateless S3 sync & backup).
    pub fn export_state_bytes(&self) -> Result<Vec<u8>> {
        let guard = self
            .records
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(encode_state_bytes(&guard))
    }

    /// Hydrate migration history from bytes produced by [`Self::export_state_bytes`],
    /// atomically persisting to disk when file-backed.
    pub fn import_state_bytes(&self, bytes: &[u8]) -> Result<()> {
        let parsed = parse_state_bytes(bytes)?;
        let mut guard = self
            .records
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        *guard = parsed;
        self.persist_locked(&guard)
    }

    fn persist_locked(&self, records: &BTreeMap<String, MigrationRecord>) -> Result<()> {
        if let Some(ref path) = self.state_path {
            let bytes = encode_state_bytes(records);
            atomic_write_bytes(path, &bytes)?;
        }
        Ok(())
    }
}

fn encode_state_bytes(records: &BTreeMap<String, MigrationRecord>) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert("version".into(), JsonValue::Int(1));
    root.insert(
        "migrations".into(),
        JsonValue::Array(records.values().map(|r| r.to_json()).collect()),
    );
    JsonValue::Object(root).to_canonical_string().into_bytes()
}

fn parse_state_bytes(bytes: &[u8]) -> Result<BTreeMap<String, MigrationRecord>> {
    let text = std::str::from_utf8(bytes).map_err(|e| DbError::Corruption(e.to_string()))?;
    let parsed = json::parse(text)?;
    let mut map = BTreeMap::new();
    if let Some(arr) = parsed.get("migrations").and_then(|x| x.as_array()) {
        for item in arr {
            let rec = MigrationRecord::from_json(item)?;
            map.insert(rec.version.clone(), rec);
        }
    }
    Ok(map)
}

/// Compute lowercase hex BLAKE3 digest of `data`.
pub fn blake3_hex(data: &[u8]) -> String {
    let digest = blake3::hash(data);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn extract_version_prefix(stem: &str) -> &str {
    let end = stem
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if end > 0 { &stem[..end] } else { stem }
}

fn extract_migration_name(stem: &str) -> String {
    let prefix_len = stem
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if prefix_len > 0 && prefix_len < stem.len() {
        let rest = stem[prefix_len..].trim_start_matches(['_', '-']);
        if !rest.is_empty() {
            return rest.to_string();
        }
    }
    stem.to_string()
}

fn compare_migration_versions(a: &str, b: &str) -> std::cmp::Ordering {
    fn key(v: &str) -> (u8, u128, &str) {
        let digit_len = v.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digit_len > 0
            && let Ok(num) = v[..digit_len].parse::<u128>()
        {
            return (0, num, v);
        }
        (1, 0, v)
    }
    key(a).cmp(&key(b))
}

/// Discover all `*.sql` migration files in `dir`, sorted numerically by leading
/// integer version (e.g. `9_y` before `10_x`) and tie-breaking lexicographically
/// by unique full-stem `version` (cleanly handling duplicate numeric prefixes
/// such as `021_dashboard_attr_rollup.sql` and `021_session_and_user_projections.sql`),
/// and hash each file's contents with BLAKE3 hex.
pub fn discover_migrations(dir: &Path) -> Result<Vec<DiscoveredMigration>> {
    if !dir.exists() {
        return Err(DbError::NotFound(format!(
            "migrations directory '{}' does not exist",
            dir.display()
        )));
    }
    if !dir.is_dir() {
        return Err(DbError::InvalidArgument(format!(
            "migrations path '{}' is not a directory",
            dir.display()
        )));
    }

    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_sql = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("sql"));
        if !is_sql {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "migration file '{}' has non-UTF8 filename",
                    path.display()
                ))
            })?
            .to_string();
        if stem.is_empty() || stem.starts_with('.') {
            continue;
        }
        let sql = fs::read_to_string(&path)?;
        let checksum = blake3_hex(sql.as_bytes());
        let name = extract_migration_name(&stem);
        out.push(DiscoveredMigration {
            version: stem,
            name,
            path,
            sql,
            checksum,
        });
    }
    out.sort_by(|a, b| compare_migration_versions(&a.version, &b.version));
    Ok(out)
}

/// Split a multi-statement SQL script into individual non-empty executable statements.
///
/// Correctly handles:
/// - `-- ...` single-line comments (including comments at EOF without newline)
/// - `/* ... */` multi-line block comments
/// - Single-quoted `'...'`, double-quoted `"..."`, and backtick-quoted `` `...` ``
///   literals/identifiers with both doubled (`''`, `""`, `` `` ``) and backslash
///   (`\'`, `\"`, `\\`) escape sequences
/// - Empty or comment-only statements (stripped cleanly).
pub fn split_sql_statements(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut statements = Vec::new();
    let mut i = 0usize;
    let mut stmt_start: Option<usize> = None;
    let mut has_code = false;

    while i < len {
        let b = bytes[i];

        // Skip leading whitespace / comments before a statement starts so returned
        // statements begin cleanly at the first SQL token rather than file header comments.
        if !has_code {
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(len);
                continue;
            }
            if b == b';' {
                i += 1;
                continue;
            }
            stmt_start = Some(i);
            has_code = true;
        }

        // Inside a statement: handle comments, quoted strings, and `;` terminator.
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            while i < len {
                let c = bytes[i];
                if c == b'\\' && quote != b'`' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if c == quote {
                    if i + 1 < len && bytes[i + 1] == quote {
                        // Doubled quote escape (`''`, `""`, `` `` ``)
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b';' {
            if let Some(start) = stmt_start.take() {
                let trimmed = sql[start..i].trim();
                if !trimmed.is_empty() {
                    statements.push(trimmed.to_string());
                }
            }
            has_code = false;
            i += 1;
            continue;
        }
        i += 1;
    }

    if has_code
        && let Some(start) = stmt_start
    {
        let trimmed = strip_trailing_comments(sql[start..].trim());
        if !trimmed.is_empty() {
            statements.push(trimmed.to_string());
        }
    }

    statements
}

fn strip_trailing_comments(s: &str) -> &str {
    // Only trims outer whitespace; comments inside/trailing a valid statement are
    // handled cleanly by the SQL lexer, and comment-only segments are never emitted
    // because `has_code` is only set on non-comment SQL tokens.
    s.trim()
}
