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
    pub missing: Vec<MigrationRecord>,
}

/// Compare a migration directory against a list of previously applied records, returning
/// applied, pending, drifted, and missing (applied in history but absent from `dir`) items.
pub fn plan_migrations_from_records(
    dir: &Path,
    mut applied: Vec<MigrationRecord>,
) -> Result<MigrationPlan> {
    let discovered = discover_migrations(dir)?;
    applied.sort_by(|a, b| compare_migration_versions(&a.version, &b.version));
    let applied_map: BTreeMap<String, MigrationRecord> = applied
        .iter()
        .cloned()
        .map(|r| (r.version.clone(), r))
        .collect();
    let mut seen_versions = std::collections::HashSet::with_capacity(discovered.len());
    let mut pending = Vec::new();
    let mut drifted = Vec::new();
    for mig in discovered {
        seen_versions.insert(mig.version.clone());
        if let Some(rec) = applied_map.get(&mig.version) {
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
    let missing = applied
        .iter()
        .filter(|r| !seen_versions.contains(&r.version))
        .cloned()
        .collect();
    Ok(MigrationPlan {
        applied,
        pending,
        drifted,
        missing,
    })
}

/// One statement of a not-yet-recorded migration that ran on this node and whose effects
/// stand. A retry of the same version on this node skips the recorded statements instead of
/// running them again. A statement that created a new object is never recorded: the failure
/// that ends its run drops that object again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationProgressStep {
    /// [`statement_hash`] of the statement text.
    pub hash: String,
    /// Whether the statement changed something that a migration rollback does not undo.
    pub irreversible: bool,
}

impl MigrationProgressStep {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("hash".into(), JsonValue::String(self.hash.clone()));
        m.insert("irreversible".into(), JsonValue::Bool(self.irreversible));
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let hash = v
            .get("hash")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DbError::Corruption("migration progress step missing hash".into()))?
            .to_string();
        // A step without the flag is treated as irreversible, so its record is never removed.
        let irreversible = v
            .get("irreversible")
            .and_then(|x| x.as_bool())
            .unwrap_or(true);
        Ok(Self { hash, irreversible })
    }
}

/// Hash identifying one migration statement in the resume progress.
pub fn statement_hash(stmt: &str) -> String {
    blake3_hex(stmt.trim().as_bytes())
}

/// Where the resume progress of a migration run must end because of an explicit transaction,
/// once one of its statements failed: the statement that opened the transaction the failure
/// undid, or `None` when no transaction undid anything.
///
/// `open_tx_from` is the statement that opened the transaction still open before the failing
/// statement, `tx_open` whether a transaction is open after it, and `resume_from` the first
/// statement of the run. A transaction open before the failing statement is cut at its start
/// even when the failing statement closed it: a failed COMMIT ends the transaction without
/// applying what it staged, so the statements since BEGIN must run again.
pub fn failed_statement_tx_cut(
    open_tx_from: Option<usize>,
    tx_open: bool,
    resume_from: usize,
) -> Option<usize> {
    open_tx_from.or(tx_open.then_some(resume_from))
}

/// Number of leading statements of `stmts` that already ran on this node for `version`
/// (`steps`, from [`MigrationStore::progress`]), after checking that each of them is unchanged.
/// A recorded statement that is now different or missing is a [`DbError::Conflict`] naming it.
pub fn resume_point(
    version: &str,
    steps: &[MigrationProgressStep],
    stmts: &[String],
) -> Result<usize> {
    for (idx, step) in steps.iter().enumerate() {
        let current = stmts.get(idx).map(|s| statement_hash(s));
        if current.as_deref() != Some(step.hash.as_str()) {
            let what = if current.is_some() {
                "is different now"
            } else {
                "is missing now"
            };
            return Err(DbError::Conflict(format!(
                "migration '{version}' statement {}/{} already ran on this node and stayed applied, but it {what}; send it unchanged to resume after it, or make the next run start at statement 1 by clearing this node's progress for '{version}': POST /api/v1/admin/migrations/rollback with {{\"version\":\"{version}\",\"clear_progress\":true}} to this node's own address (not through a coordinator), or, with the node stopped, delete {MIGRATION_PROGRESS_FILE} from its data directory",
                idx + 1,
                stmts.len().max(steps.len())
            )));
        }
    }
    Ok(steps.len())
}

/// Durable, crash-safe store for applied SQL schema migrations persisted
/// atomically to `<data_dir>/schema_migrations.json`.
///
/// It also keeps, in `<data_dir>/schema_migration_progress.json`, the statements of each
/// unrecorded migration that ran on this node and stayed applied, so a retry resumes after
/// them. That file is local to the node: it is not part of [`Self::export_state_bytes`].
pub struct MigrationStore {
    state_path: Option<PathBuf>,
    records: RwLock<BTreeMap<String, MigrationRecord>>,
    progress_path: Option<PathBuf>,
    progress: RwLock<BTreeMap<String, Vec<MigrationProgressStep>>>,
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
        let progress_path = dir.join(MIGRATION_PROGRESS_FILE);
        let progress = if progress_path.exists() {
            let raw = fs::read(&progress_path)?;
            // Refuse to open rather than lose the record of statements that stayed applied, but
            // name the file and the way out.
            parse_progress_bytes(&raw).map_err(|e| {
                DbError::Corruption(format!(
                    "migration resume progress file '{}' cannot be parsed: {e}; it holds only the progress of migrations that failed partway on this node, so delete it to open the database and let the next run of each such migration start at statement 1",
                    progress_path.display()
                ))
            })?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            state_path: Some(state_path),
            records: RwLock::new(records),
            progress_path: Some(progress_path),
            progress: RwLock::new(progress),
        })
    }

    /// Create an ephemeral in-memory migration store (for unit tests / dry-run plans).
    pub fn in_memory() -> Self {
        Self {
            state_path: None,
            records: RwLock::new(BTreeMap::new()),
            progress_path: None,
            progress: RwLock::new(BTreeMap::new()),
        }
    }

    /// Statements of the unrecorded migration `version` that ran on this node and stayed
    /// applied, in order (empty when there are none).
    pub fn progress(&self, version: &str) -> Result<Vec<MigrationProgressStep>> {
        let guard = self
            .progress
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.get(version).cloned().unwrap_or_default())
    }

    /// Replace the resume progress of `version` and persist it atomically. Empty `steps`
    /// removes it.
    pub fn set_progress(&self, version: &str, steps: Vec<MigrationProgressStep>) -> Result<()> {
        let mut guard = self
            .progress
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if steps.is_empty() {
            if guard.remove(version).is_none() {
                return Ok(());
            }
        } else {
            guard.insert(version.to_string(), steps);
        }
        self.persist_progress_locked(&guard)
    }

    /// Remove the resume progress of `version`. Returns whether there was any.
    pub fn clear_progress(&self, version: &str) -> Result<bool> {
        let had = !self.progress(version)?.is_empty();
        self.set_progress(version, Vec::new())?;
        Ok(had)
    }

    fn persist_progress_locked(
        &self,
        progress: &BTreeMap<String, Vec<MigrationProgressStep>>,
    ) -> Result<()> {
        let Some(ref path) = self.progress_path else {
            return Ok(());
        };
        if progress.is_empty() {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(DbError::Io(e)),
            }
            return Ok(());
        }
        let mut versions = BTreeMap::new();
        for (version, steps) in progress {
            versions.insert(
                version.clone(),
                JsonValue::Array(steps.iter().map(MigrationProgressStep::to_json).collect()),
            );
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("migrations".into(), JsonValue::Object(versions));
        atomic_write_bytes(path, JsonValue::Object(root).to_canonical_string().as_bytes())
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

    /// Remove a previously recorded migration (used to roll back partial multi-shard failures).
    pub fn remove_applied(&self, version: &str) -> Result<bool> {
        let mut guard = self
            .records
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let removed = guard.remove(version).is_some();
        if removed {
            self.persist_locked(&guard)?;
        }
        Ok(removed)
    }

    /// Compare a migration directory against applied history, returning
    /// `(applied, pending, drifted)`.
    pub fn plan(&self, dir: &Path) -> Result<MigrationPlan> {
        let guard = self
            .records
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let applied: Vec<MigrationRecord> = guard.values().cloned().collect();
        drop(guard);
        plan_migrations_from_records(dir, applied)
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

/// Node-local resume progress of unrecorded migrations (see [`MigrationStore::progress`]).
const MIGRATION_PROGRESS_FILE: &str = "schema_migration_progress.json";

fn parse_progress_bytes(bytes: &[u8]) -> Result<BTreeMap<String, Vec<MigrationProgressStep>>> {
    let text = std::str::from_utf8(bytes).map_err(|e| DbError::Corruption(e.to_string()))?;
    let parsed = json::parse(text)?;
    let versions = parsed
        .get("migrations")
        .and_then(|x| x.as_object())
        .ok_or_else(|| {
            DbError::Corruption(format!("{MIGRATION_PROGRESS_FILE} missing 'migrations' object"))
        })?;
    let mut map = BTreeMap::new();
    for (version, steps) in versions {
        let arr = steps.as_array().ok_or_else(|| {
            DbError::Corruption(format!(
                "{MIGRATION_PROGRESS_FILE} entry '{version}' is not an array"
            ))
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for step in arr {
            out.push(MigrationProgressStep::from_json(step)?);
        }
        if !out.is_empty() {
            map.insert(version.clone(), out);
        }
    }
    Ok(map)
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

fn is_down_migration_stem(stem: &str) -> bool {
    let bytes = stem.as_bytes();
    bytes.len() > 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b".down")
}

/// Discover forward `*.sql` migration files in `dir`, ignoring rollback
/// `*.down.sql` files (case-insensitive) while preserving the full filename stem
/// as `version` (e.g. `000001_events.up.sql` -> `000001_events.up`). Results are
/// sorted numerically by leading integer version (e.g. `9_y` before `10_x`) and
/// tie-broken lexicographically by unique full-stem `version` (cleanly handling
/// duplicate numeric prefixes such as `021_dashboard_attr_rollup.sql` and
/// `021_session_and_user_projections.sql`), with each file's contents hashed
/// with BLAKE3 hex.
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
        if is_down_migration_stem(&stem) {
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

/// Skip a `/* ... */` block comment starting at `bytes[start..start+2] == b"/*"`,
/// tracking nested `/* ... */` depth. Returns `(next_index, terminated, had_nesting)`.
fn skip_nested_block_comment(bytes: &[u8], start: usize) -> (usize, bool, bool) {
    let len = bytes.len();
    let mut i = start + 2;
    let mut depth = 1usize;
    let mut had_nesting = false;
    while i < len && depth > 0 {
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            had_nesting = true;
            i += 2;
        } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    (i, depth == 0, had_nesting)
}

/// Split a multi-statement migration SQL script into individual non-empty executable statements,
/// tracking ClickHouse-compatible nested `/* ... */` block-comment depth and returning a parse
/// error before any statement executes if any block comment is unterminated.
///
/// Correctly handles:
/// - `-- ...` single-line comments (including comments at EOF without newline)
/// - `/* ... */` multi-line and nested block comments (inline nested comments within a statement
///   are normalized to a single space so downstream single-statement lexing remains consistent)
/// - Single-quoted `'...'`, double-quoted `"..."`, and backtick-quoted `` `...` ``
///   literals/identifiers with both doubled (`''`, `""`, `` `` ``) and backslash
///   (`\'`, `\"`, `\\`) escape sequences
/// - Empty or comment-only statements (stripped cleanly).
pub fn split_sql_statements_checked(sql: &str) -> Result<Vec<String>> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut statements = Vec::new();
    let mut i = 0usize;
    let mut cur = String::new();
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
                let (next_i, terminated, _) = skip_nested_block_comment(bytes, i);
                if !terminated {
                    return Err(DbError::QueryParse("unterminated block comment".into()));
                }
                i = next_i;
                continue;
            }
            if b == b';' {
                i += 1;
                continue;
            }
            has_code = true;
        }

        // Inside a statement: handle comments, quoted strings, and `;` terminator.
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            cur.push_str(&sql[start..i]);
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            let (next_i, terminated, had_nesting) = skip_nested_block_comment(bytes, i);
            if !terminated {
                return Err(DbError::QueryParse("unterminated block comment".into()));
            }
            if had_nesting {
                // Normalize inline nested comments to a space so the non-nested statement lexer
                // parses the outer statement cleanly without misinterpreting inner delimiters.
                cur.push(' ');
            } else {
                cur.push_str(&sql[start..next_i]);
            }
            i = next_i;
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            let start = i;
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
            cur.push_str(&sql[start..i]);
            continue;
        }
        if b == b';' {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                statements.push(trimmed.to_string());
            }
            cur.clear();
            has_code = false;
            i += 1;
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        cur.push(ch);
        i += ch.len_utf8();
    }

    if has_code {
        let trimmed = strip_trailing_comments(cur.trim());
        if !trimmed.is_empty() {
            statements.push(trimmed.to_string());
        }
    }

    Ok(statements)
}

/// Split a migration SQL script according to the active Multi-Raft apply level.
///
/// At or above [`crate::cluster::apply_level::LEVEL_NESTED_MIGRATION_COMMENTS`], uses
/// [`split_sql_statements_checked`] (nested `/* ... */` depth tracking and strict
/// unterminated-comment rejection). Below that level, uses [`split_sql_statements`] so
/// leader-side checks and level-1 replicas observe identical statements.
pub fn split_migration_sql_at(level: u32, sql: &str) -> Result<Vec<String>> {
    if level >= crate::cluster::apply_level::LEVEL_NESTED_MIGRATION_COMMENTS {
        split_sql_statements_checked(sql)
    } else {
        Ok(split_sql_statements(sql))
    }
}

/// Split a multi-statement SQL script into individual non-empty executable statements.
///
/// Preserves standard non-nested `/* ... */` block-comment scanning for general CLI/query
/// callers (e.g., comments containing `/*` path globs like `/* logs/*.json */`). Migration
/// callers that require ClickHouse-compatible nested block-comment depth tracking and strict
/// unterminated-comment rejection should use [`split_sql_statements_checked`].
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

#[cfg(test)]
mod progress_tests {
    use super::*;

    fn step(stmt: &str, irreversible: bool) -> MigrationProgressStep {
        MigrationProgressStep {
            hash: statement_hash(stmt),
            irreversible,
        }
    }

    #[test]
    fn progress_persists_across_reopen_and_stays_out_of_the_exported_history() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mig_progress_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let steps = vec![
            step("CREATE TABLE IF NOT EXISTS t (k Int64) ENGINE=MergeTree ORDER BY k", false),
            step("INSERT INTO t VALUES (1)", true),
        ];
        {
            let store = MigrationStore::open(&dir).unwrap();
            store.set_progress("001_a", steps.clone()).unwrap();
        }
        let store = MigrationStore::open(&dir).unwrap();
        assert_eq!(store.progress("001_a").unwrap(), steps);
        assert!(store.progress("002_b").unwrap().is_empty());
        assert!(!String::from_utf8(store.export_state_bytes().unwrap())
            .unwrap()
            .contains("001_a"));
        assert!(store.clear_progress("001_a").unwrap());
        assert!(!store.clear_progress("001_a").unwrap());
        assert!(!dir.join(MIGRATION_PROGRESS_FILE).exists());
        drop(store);
        let store = MigrationStore::open(&dir).unwrap();
        assert!(store.progress("001_a").unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resume_point_skips_unchanged_statements_and_refuses_changed_ones() {
        let stmts: Vec<String> = ["INSERT INTO t VALUES (1)", "INSERT INTO t VALUES (2)", "SELECT 1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let steps = vec![
            step("INSERT INTO t VALUES (1)", true),
            step(" INSERT INTO t VALUES (2) ", true),
        ];
        assert_eq!(resume_point("v", &[], &stmts).unwrap(), 0);
        assert_eq!(resume_point("v", &steps, &stmts).unwrap(), 2);

        let mut edited = stmts.clone();
        edited[1] = "INSERT INTO t VALUES (3)".into();
        let err = resume_point("v", &steps, &edited).unwrap_err();
        assert!(matches!(err, DbError::Conflict(_)), "{err}");
        assert!(err.to_string().contains("statement 2/3"), "{err}");

        let err = resume_point("v", &steps, &stmts[..1]).unwrap_err();
        assert!(err.to_string().contains("is missing now"), "{err}");
    }

    #[test]
    fn a_failed_commit_cuts_the_progress_at_its_begin() {
        // [INSERT, BEGIN, INSERT, COMMIT]: COMMIT (statement 3) fails. It already ended the
        // transaction that BEGIN (statement 1) opened, so no transaction is open after it, yet
        // the staged INSERT never applied: the progress must end before BEGIN.
        assert_eq!(failed_statement_tx_cut(Some(1), false, 0), Some(1));
        // A statement inside the still-open transaction fails: same cut.
        assert_eq!(failed_statement_tx_cut(Some(1), true, 0), Some(1));
        // No transaction before or after the failing statement: nothing is cut.
        assert_eq!(failed_statement_tx_cut(None, false, 2), None);
        // A transaction open only after the failing statement: cut at the run's first statement.
        assert_eq!(failed_statement_tx_cut(None, true, 2), Some(2));
    }

    #[test]
    fn a_corrupt_progress_file_fails_open_closed() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mig_progress_bad_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(MIGRATION_PROGRESS_FILE), b"{\"migrations\":{\"v\":[{}]}}").unwrap();
        assert!(MigrationStore::open(&dir).is_err());
        // Every parse error names the file and the fix: a step without a hash, malformed JSON,
        // and a document without the `migrations` object.
        for bad in [
            &b"{\"migrations\":{\"v\":[{}]}}"[..],
            &b"{not json"[..],
            &b"{\"version\":1}"[..],
        ] {
            fs::write(dir.join(MIGRATION_PROGRESS_FILE), bad).unwrap();
            let msg = match MigrationStore::open(&dir) {
                Ok(_) => panic!("a corrupt progress file must fail the open"),
                Err(e) => e.to_string(),
            };
            assert!(msg.contains(MIGRATION_PROGRESS_FILE), "{msg}");
            assert!(msg.contains("delete it"), "{msg}");
        }
        // Deleting the file, as the error says, opens the store with no progress.
        fs::remove_file(dir.join(MIGRATION_PROGRESS_FILE)).unwrap();
        assert!(MigrationStore::open(&dir).unwrap().progress("v").unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_sql_statements_tracks_nested_block_comments() {
        // ClickHouse 24.8 `--multiquery` oracle: nested `/* ... /* ... */ ... */` comments
        // treat the entire outer block as one comment, so both the dashdash-closing and
        // multiline variants yield 2 executable statements and never run the inner DROP TABLE.
        let dashdash_nested = "\
CREATE TABLE note (id UInt64) ENGINE = MergeTree ORDER BY id;
/* disabled: /* old */ DROP TABLE keep;
-- */
INSERT INTO note VALUES (1);
";
        let stmts = split_sql_statements_checked(dashdash_nested).unwrap();
        assert_eq!(stmts.len(), 2, "got: {stmts:?}");
        assert!(stmts[0].starts_with("CREATE TABLE note"));
        assert!(stmts[1].starts_with("INSERT INTO note VALUES (1)"));
        assert!(stmts.iter().all(|s| !s.contains("DROP TABLE")));

        let multiline_nested = "\
CREATE TABLE note (id UInt64) ENGINE = MergeTree ORDER BY id;
/* disabled for now:
 /* old: rebuild keep */
 DROP TABLE keep;
*/
INSERT INTO note VALUES (1);
";
        let stmts2 = split_sql_statements_checked(multiline_nested).unwrap();
        assert_eq!(stmts2.len(), 2, "got: {stmts2:?}");
        assert!(stmts2.iter().all(|s| !s.contains("DROP TABLE")));

        // Inline nested comment within a statement is normalized to whitespace so the
        // downstream statement lexer parses it cleanly.
        let deep_nested = "SELECT /* a /* b /* c */ still b */ still a */ 1; SELECT 2;";
        let stmts3 = split_sql_statements_checked(deep_nested).unwrap();
        assert_eq!(stmts3.len(), 2, "got: {stmts3:?}");
        assert_eq!(stmts3[0], "SELECT   1");
        assert_eq!(stmts3[1], "SELECT 2");

        // Unterminated nested or plain block comments fail before any statement runs.
        let unterminated_nested = "CREATE TABLE keep (id UInt64) ENGINE = MergeTree ORDER BY id;\n/* outer /* inner */";
        let err = split_sql_statements_checked(unterminated_nested).unwrap_err();
        assert!(matches!(err, DbError::QueryParse(_)), "{err}");

        let unterminated_plain = "SELECT 1; /* unclosed comment";
        let err2 = split_sql_statements_checked(unterminated_plain).unwrap_err();
        assert!(matches!(err2, DbError::QueryParse(_)), "{err2}");

        // Non-migration `split_sql_statements` preserves standard flat `/* ... */` behavior so
        // general CLI/query scripts containing path globs like `/* logs/*.json */` never drop
        // subsequent statements.
        let glob_comment = "SELECT 1; /* logs/*.json */ SELECT 2;";
        let non_mig = split_sql_statements(glob_comment);
        assert_eq!(non_mig, vec!["SELECT 1".to_string(), "SELECT 2".to_string()]);

        // Level-aware migration splitter switches at `LEVEL_NESTED_MIGRATION_COMMENTS`.
        let nested_prefix = "/* a /* b */ c */ APPLY RETENTION";
        assert_eq!(
            split_migration_sql_at(
                crate::cluster::apply_level::LEVEL_NESTED_MIGRATION_COMMENTS,
                nested_prefix
            )
            .unwrap(),
            vec!["APPLY RETENTION".to_string()]
        );
        assert_eq!(
            split_migration_sql_at(
                crate::cluster::apply_level::APPLY_LEVEL_MIN,
                nested_prefix
            )
            .unwrap(),
            vec!["c */ APPLY RETENTION".to_string()]
        );
        assert_eq!(
            split_migration_sql_at(
                crate::cluster::apply_level::APPLY_LEVEL_MIN,
                glob_comment
            )
            .unwrap(),
            vec!["SELECT 1".to_string(), "SELECT 2".to_string()]
        );
        assert!(matches!(
            split_migration_sql_at(
                crate::cluster::apply_level::LEVEL_NESTED_MIGRATION_COMMENTS,
                "/* a /* b */ APPLY RETENTION"
            ),
            Err(DbError::QueryParse(_))
        ));
    }

    #[test]
    fn discover_migrations_skips_down_sql_and_preserves_full_stem() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mig_discover_up_down_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("000001_init.sql"), "SELECT 1;").unwrap();
        fs::write(dir.join("000002_note.sql"), "SELECT 2;").unwrap();
        fs::write(dir.join("000003_u.sql"), "SELECT 3;").unwrap();
        fs::write(dir.join("000004_score.up.sql"), "SELECT 4;").unwrap();
        fs::write(dir.join("000004_score.down.sql"), "DROP TABLE IF EXISTS score;").unwrap();
        fs::write(dir.join("000005_mixed.DOWN.SQL"), "DROP TABLE IF EXISTS mixed;").unwrap();
        fs::write(dir.join("000006_case.Down.Sql"), "DROP TABLE IF EXISTS case_t;").unwrap();
        fs::write(dir.join("000007_upper.UP.SQL"), "SELECT 7;").unwrap();
        // Plain stems ending with `_down` or `_up` are normal forward migrations.
        fs::write(dir.join("000008_down.sql"), "SELECT 8;").unwrap();
        fs::write(dir.join("000009_up.sql"), "SELECT 9;").unwrap();
        // Multi-byte UTF-8 stem before `.up.sql` / `.down.sql`.
        fs::write(dir.join("000010_caf\u{00e9}.up.sql"), "SELECT 10;").unwrap();
        fs::write(dir.join("000010_caf\u{00e9}.down.sql"), "DROP TABLE IF EXISTS cafe;").unwrap();
        // Hidden dotfiles including `.down.sql` / `.up.sql` are skipped.
        fs::write(dir.join(".down.sql"), "DROP TABLE IF EXISTS nope;").unwrap();
        fs::write(dir.join(".up.sql"), "SELECT 0;").unwrap();

        let discovered = discover_migrations(&dir).unwrap();
        let pairs: Vec<(&str, &str)> = discovered
            .iter()
            .map(|m| (m.version.as_str(), m.name.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("000001_init", "init"),
                ("000002_note", "note"),
                ("000003_u", "u"),
                ("000004_score.up", "score.up"),
                ("000007_upper.UP", "upper.UP"),
                ("000008_down", "down"),
                ("000009_up", "up"),
                ("000010_caf\u{00e9}.up", "caf\u{00e9}.up"),
            ]
        );
        assert_eq!(discovered[3].checksum, blake3_hex(b"SELECT 4;"));
        assert_eq!(discovered[3].version_prefix(), "000004");

        // Coexisting `.sql` and `.up.sql` files retain distinct full-stem version keys.
        fs::write(dir.join("000004_score.sql"), "SELECT 40;").unwrap();
        let with_plain = discover_migrations(&dir).unwrap();
        let versions: Vec<&str> = with_plain.iter().map(|m| m.version.as_str()).collect();
        assert!(versions.contains(&"000004_score"), "{versions:?}");
        assert!(versions.contains(&"000004_score.up"), "{versions:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_migrations_matches_existing_up_stem_history() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mig_plan_up_stem_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        let up1_sql = "CREATE TABLE IF NOT EXISTS events (id Int64) ENGINE = MergeTree() ORDER BY id;\n";
        fs::write(dir.join("000001_events.up.sql"), up1_sql).unwrap();

        let existing = MigrationRecord {
            version: "000001_events.up".into(),
            name: "events.up".into(),
            checksum: blake3_hex(up1_sql.as_bytes()),
            applied_at_ns: 1,
            execution_ms: 1,
            statements_count: 1,
            status: "applied".into(),
        };

        let plan = plan_migrations_from_records(&dir, vec![existing.clone()]).unwrap();
        assert_eq!(plan.applied.len(), 1);
        assert!(plan.pending.is_empty(), "expected no pending: {:?}", plan.pending);
        assert!(plan.drifted.is_empty(), "expected no drift: {:?}", plan.drifted);
        assert!(plan.missing.is_empty(), "expected no missing: {:?}", plan.missing);

        // Adding a matching `.down.sql` plus a new `.up.sql`/`.down.sql` pair keeps existing
        // history intact and schedules only the new forward file.
        fs::write(dir.join("000001_events.down.sql"), "DROP TABLE IF EXISTS events;\n").unwrap();
        fs::write(
            dir.join("000002_extra.up.sql"),
            "ALTER TABLE events ADD COLUMN IF NOT EXISTS note String DEFAULT '';\n",
        )
        .unwrap();
        fs::write(
            dir.join("000002_extra.down.sql"),
            "ALTER TABLE events DROP COLUMN IF EXISTS note;\n",
        )
        .unwrap();

        let plan2 = plan_migrations_from_records(&dir, vec![existing]).unwrap();
        assert_eq!(plan2.applied.len(), 1);
        assert_eq!(plan2.pending.len(), 1);
        assert_eq!(plan2.pending[0].version, "000002_extra.up");
        assert!(plan2.drifted.is_empty());
        assert!(plan2.missing.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
