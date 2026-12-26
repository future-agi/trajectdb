//! Immutable per-DDL records after an atomic catalog checkpoint. The first
//! schema can live in the legacy JSON checkpoint. Later edits, including both
//! sides of a rename, each commit with a single fsynced atomic rename.
use crate::{
    codec::json::{self, JsonValue},
    crypto::{
        aead::{KeyRing, is_aead_envelope},
        blake3,
    },
    error::{DbError, Result},
    model::ids::Hash256,
    storage::custom_tables::{atomic_write_bytes, remove_file_if_exists, validate_identifier},
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

/// A rename record replayed from the catalog log above the last checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ReplayedRename {
    pub from: String,
    pub to: String,
    /// Staging token recorded by a staged (encrypted) rename when it commits. `None` for
    /// in-place (plaintext) renames, which never stage a `.rename-<table>` directory.
    pub staging_id: Option<String>,
    /// `false` once a later `DROP` record removes the table this rename produced, so a
    /// subsequent `CREATE` with the same name never inherits this rename record.
    pub live: bool,
}

pub(super) struct CatalogLog {
    dir: PathBuf,
    kind: &'static str,
    sequence: AtomicU64,
    checkpoint_seq: AtomicU64,
    /// Every rename record the last [`Self::replay`] applied above the checkpoint, in log
    /// order.
    replayed_renames: Mutex<Vec<ReplayedRename>>,
    /// Serialises [`Self::append`], [`Self::checkpoint`] and [`Self::fold`]. An
    /// append takes its sequence and writes its record under this lock, so a checkpoint or fold
    /// that reads `sequence` under it finds every record at or below that sequence on disk, and
    /// never publishes or deletes past a record still being written. It is the innermost lock:
    /// nothing else is acquired while it is held.
    append_lock: Mutex<()>,
}

/// Rows by name after [`CatalogLog::apply_records`], the rename records applied in log order,
/// and the sequence of the last record applied.
type AppliedRecords = (BTreeMap<String, JsonValue>, Vec<ReplayedRename>, u64);

impl CatalogLog {
    pub fn new(dir: &Path, kind: &'static str) -> Self {
        Self {
            dir: dir.into(),
            kind,
            sequence: AtomicU64::new(0),
            checkpoint_seq: AtomicU64::new(0),
            replayed_renames: Mutex::new(Vec::new()),
            append_lock: Mutex::new(()),
        }
    }

    fn lock_appends(&self) -> std::sync::MutexGuard<'_, ()> {
        // The lock guards no data, so a panic while it was held leaves nothing inconsistent.
        self.append_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The rename records that the last [`Self::replay`] applied on top of the checkpoint, in
    /// log order. A rename commits its record before it moves the table's files, so these are
    /// the only renames whose file moves a crash can have interrupted. A checkpoint folds a
    /// record only after its moves finished.
    pub fn replayed_renames(&self) -> Vec<ReplayedRename> {
        self.replayed_renames
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn pending_count(&self) -> u64 {
        self.sequence
            .load(Ordering::Acquire)
            .saturating_sub(self.checkpoint_seq.load(Ordering::Acquire))
    }

    pub fn has_pending(&self) -> bool {
        self.pending_count() > 0
    }

    fn filename(&self, seq: u64, name: &str) -> String {
        let digest = Hash256(blake3::hash(name.as_bytes())).to_hex();
        format!("{}-{seq:020}-{digest}.ddl", self.kind)
    }

    pub fn append(
        &self,
        name: &str,
        prior: Option<&str>,
        entry: Option<JsonValue>,
        kr: Option<&KeyRing>,
    ) -> Result<()> {
        self.append_with_staging(name, prior, None, entry, kr)
    }

    pub fn append_rename(
        &self,
        name: &str,
        prior: &str,
        staging_id: Option<&str>,
        entry: JsonValue,
        kr: Option<&KeyRing>,
    ) -> Result<()> {
        self.append_with_staging(name, Some(prior), staging_id, Some(entry), kr)
    }

    fn append_with_staging(
        &self,
        name: &str,
        prior: Option<&str>,
        staging_id: Option<&str>,
        entry: Option<JsonValue>,
        kr: Option<&KeyRing>,
    ) -> Result<()> {
        validate_identifier(name)?;
        let mut row = BTreeMap::new();
        row.insert("name".into(), JsonValue::String(name.into()));
        if let Some(from) = prior {
            row.insert("from".into(), JsonValue::String(from.into()));
        }
        if let Some(token) = staging_id {
            row.insert("staging_id".into(), JsonValue::String(token.into()));
        }
        row.insert("entry".into(), entry.unwrap_or(JsonValue::Null));
        let payload = if crate::cluster::apply_level::canonicalize_non_finite_floats_active() {
            JsonValue::Object(row).to_canonical_string().into_bytes()
        } else {
            JsonValue::Object(row)
                .to_tagged_internal_string()
                .into_bytes()
        };
        // Held from taking the sequence until the record is on disk (see `append_lock`).
        let _order = self.lock_appends();
        let seq = self.sequence.fetch_add(1, Ordering::AcqRel) + 1;
        let filename = self.filename(seq, name);
        let bytes = if let Some(key) = kr.filter(|k| k.has_master_key()) {
            key.encrypt(filename.as_bytes(), &payload)?
        } else {
            payload
        };
        atomic_write_bytes(&self.dir.join(filename), &bytes)
    }

    fn records(&self) -> Result<BTreeMap<u64, PathBuf>> {
        let mut out = BTreeMap::new();
        if !self.dir.try_exists()? {
            return Ok(out);
        }
        for entry in fs::read_dir(&self.dir)? {
            let p = entry?.path();
            let Some(file) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // atomic_write_bytes always prefixes temporary names with a dot.
            if !file.starts_with(self.kind) || !file.ends_with(".ddl") {
                continue;
            }
            let seq = file
                .split('-')
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| DbError::Corruption("invalid catalog delta sequence".into()))?;
            if out.insert(seq, p).is_some() {
                return Err(DbError::Corruption(
                    "duplicate catalog delta sequence".into(),
                ));
            }
        }
        Ok(out)
    }

    pub fn replay(
        &self,
        snapshot: &JsonValue,
        base: &[JsonValue],
        kr: Option<&KeyRing>,
    ) -> Result<Vec<JsonValue>> {
        let through = snapshot
            .get("catalog_seq")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        self.sequence.store(through, Ordering::Release);
        self.checkpoint_seq.store(through, Ordering::Release);
        let (rows, renames, last_seq) =
            self.apply_records(base_rows(base)?, through, None, kr)?;
        self.sequence.store(last_seq, Ordering::Release);
        *self
            .replayed_renames
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = renames;
        Ok(rows.into_values().collect())
    }

    /// Apply, in sequence order, every record with a sequence above `through_checkpoint` (and
    /// at or below `upto`, when given) to `rows`, with the rules open uses: each record must
    /// decrypt under the master key when one is configured (and must not be plaintext then),
    /// its file name must match its sequence and table name, a rename record removes its old
    /// name, a `null` entry drops the table, and any other entry must name the record's table.
    /// Returns the rows, the renames applied in log order and the last sequence applied
    /// (`through_checkpoint` when none was). Changes no state of the log.
    fn apply_records(
        &self,
        mut rows: BTreeMap<String, JsonValue>,
        through_checkpoint: u64,
        upto: Option<u64>,
        kr: Option<&KeyRing>,
    ) -> Result<AppliedRecords> {
        let mut renames: Vec<ReplayedRename> = Vec::new();
        let mut chain_ends: Vec<Option<String>> = Vec::new();
        let mut last_seq = through_checkpoint;
        for (seq, path) in self.records()? {
            if seq <= through_checkpoint {
                continue;
            }
            if upto.is_some_and(|limit| seq > limit) {
                break;
            }
            let filename = path.file_name().unwrap().to_str().unwrap();
            let raw = fs::read(&path)?;
            let payload = match (is_aead_envelope(&raw), kr.filter(|k| k.has_master_key())) {
                (true, Some(key)) => key.decrypt(filename.as_bytes(), &raw).map_err(|e| {
                    DbError::Corruption(format!(
                        "corrupt or undecryptable catalog metadata delta at '{}': {e}; verify KMS key configuration or restore from backup before restarting",
                        path.display()
                    ))
                })?,
                (true, None) => {
                    return Err(DbError::PermissionDenied(format!(
                        "encrypted catalog metadata delta at '{}' requires master key",
                        path.display()
                    )));
                }
                (false, Some(_)) => {
                    return Err(DbError::Corruption(format!(
                        "plaintext catalog metadata delta at '{}' rejected under TDE",
                        path.display()
                    )));
                }
                (false, None) => raw,
            };
            let text = std::str::from_utf8(&payload).map_err(|e| {
                DbError::Corruption(format!(
                    "corrupt catalog metadata delta at '{}' (invalid UTF-8): {e}; restore from backup or inspect/repair the pending .ddl metadata file before restarting",
                    path.display()
                ))
            })?;
            let row = json::parse_tagged_internal(text).map_err(|e| {
                DbError::Corruption(format!(
                    "corrupt catalog metadata delta at '{}': {e}; restore from backup or inspect/repair the pending .ddl metadata file before restarting",
                    path.display()
                ))
            })?;
            let name = row
                .get("name")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    DbError::Corruption(format!(
                        "corrupt catalog metadata delta at '{}': missing required 'name' field; restore from backup or inspect/repair the pending .ddl metadata file before restarting",
                        path.display()
                    ))
                })?;
            if filename != self.filename(seq, name) {
                return Err(DbError::Corruption(format!(
                    "corrupt catalog metadata delta at '{}': catalog delta identity mismatch; restore from backup or inspect/repair the pending .ddl metadata file before restarting",
                    path.display()
                )));
            }
            let staging_id = match row.get("staging_id") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) if !s.is_empty() => Some(s.clone()),
                _ => return Err(DbError::Corruption("invalid catalog delta staging_id".into())),
            };
            if let Some(old) = row.get("from").and_then(JsonValue::as_str) {
                rows.remove(old);
                for end in &mut chain_ends {
                    if end.as_deref() == Some(old) {
                        *end = Some(name.to_owned());
                    }
                }
                renames.push(ReplayedRename {
                    from: old.to_owned(),
                    to: name.to_owned(),
                    staging_id,
                    live: true,
                });
                chain_ends.push(Some(name.to_owned()));
            }
            match row.get("entry") {
                Some(JsonValue::Null) => {
                    rows.remove(name);
                    for (rename, end) in renames.iter_mut().zip(&mut chain_ends) {
                        if end.as_deref() == Some(name) {
                            rename.live = false;
                            *end = None;
                        }
                    }
                }
                Some(value) if value.get("name").and_then(JsonValue::as_str) == Some(name) => {
                    rows.insert(name.to_owned(), value.clone());
                }
                _ => {
                    return Err(DbError::Corruption(format!(
                        "corrupt catalog metadata delta at '{}': invalid catalog delta entry; restore from backup or inspect/repair the pending .ddl metadata file before restarting",
                        path.display()
                    )));
                }
            }
            last_seq = seq;
        }
        Ok((rows, renames, last_seq))
    }

    // Callers exclude new DDL during a full checkpoint. Publish its sequence
    // before reclaiming records, so a crash during cleanup cannot replay a
    // stale DROP or rename over a later snapshot import.
    pub fn checkpoint(
        &self,
        path: &Path,
        mut root: BTreeMap<String, JsonValue>,
        aad: &[u8],
        kr: Option<&KeyRing>,
    ) -> Result<()> {
        let _order = self.lock_appends();
        let through = self.sequence.load(Ordering::Acquire);
        root.insert("catalog_seq".into(), JsonValue::Int(through as i64));
        let payload = if crate::cluster::apply_level::canonicalize_non_finite_floats_active() {
            JsonValue::Object(root).to_canonical_string().into_bytes()
        } else {
            JsonValue::Object(root)
                .to_tagged_internal_string()
                .into_bytes()
        };
        let bytes = if let Some(key) = kr.filter(|k| k.has_master_key()) {
            key.encrypt(aad, &payload)?
        } else {
            payload
        };
        atomic_write_bytes(path, &bytes)?;
        self.checkpoint_seq.store(through, Ordering::Release);
        for (seq, path) in self.records()? {
            if seq <= through {
                remove_file_if_exists(&path)?;
            }
        }
        Ok(())
    }

    /// Fold the pending records into the custom-table catalog root at `path`
    /// without the caller's in-memory catalog, so no whole-store lock is needed.
    ///
    /// Under `append_lock`: read `through = sequence`, decode the current root with
    /// `decode_root`, apply every record above the root's `catalog_seq` and at or below
    /// `through` with the rules open uses ([`Self::apply_records`]), and write
    /// `{version: 2, tables, catalog_seq: through}` (encrypted under `aad` when `kr` holds a
    /// master key, as [`Self::checkpoint`] writes it). Only then is `checkpoint_seq` published
    /// and are the records at or below `through` removed, so a crash before or during the
    /// removals leaves records that the next open skips. The root's table entries are carried
    /// as raw JSON, so entries that open holds unavailable (a corrupt schema, a missing table
    /// directory) are kept byte for byte, as the full checkpoint keeps them. Reopening after a
    /// fold gives the same catalog entries as reopening before it.
    ///
    /// Any error in reading, decoding, applying or encrypting is returned before `path` is
    /// written; an error while removing folded records leaves them for the next fold, and open
    /// skips them meanwhile. Nothing is done when no record is
    /// pending, when `path` does not exist (open replays no record without a root) or when
    /// the root already covers `through`. `sequence` and the replayed renames are never
    /// changed. The root shape is the custom-table catalog's; the view catalog does not use
    /// this.
    pub fn fold(
        &self,
        path: &Path,
        aad: &[u8],
        kr: Option<&KeyRing>,
        decode_root: impl FnOnce(&[u8]) -> Result<JsonValue>,
    ) -> Result<()> {
        let _order = self.lock_appends();
        let through = self.sequence.load(Ordering::Acquire);
        if through == self.checkpoint_seq.load(Ordering::Acquire) || !path.try_exists()? {
            return Ok(());
        }
        let root = decode_root(&fs::read(path)?)?;
        let root_seq = root
            .get("catalog_seq")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        if root_seq >= through {
            return Ok(());
        }
        let base = root
            .get("tables")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                DbError::Corruption(format!(
                    "corrupt custom-table catalog metadata at '{}': missing required 'tables' array; restore from backup or inspect/repair the metadata file before restarting",
                    path.display()
                ))
            })?;
        let (rows, _, _) = self.apply_records(base_rows(base)?, root_seq, Some(through), kr)?;
        let mut folded = BTreeMap::new();
        folded.insert("version".into(), JsonValue::Int(2));
        folded.insert("tables".into(), JsonValue::Array(rows.into_values().collect()));
        folded.insert("catalog_seq".into(), JsonValue::Int(through as i64));
        let payload = if crate::cluster::apply_level::canonicalize_non_finite_floats_active() {
            JsonValue::Object(folded).to_canonical_string().into_bytes()
        } else {
            JsonValue::Object(folded)
                .to_tagged_internal_string()
                .into_bytes()
        };
        let bytes = if let Some(key) = kr.filter(|k| k.has_master_key()) {
            key.encrypt(aad, &payload)?
        } else {
            payload
        };
        atomic_write_bytes(path, &bytes)?;
        self.checkpoint_seq.store(through, Ordering::Release);
        crate::fault_hooks::crash_point("catalog_fold_after_publish");
        for (seq, record) in self.records()? {
            if seq <= through {
                remove_file_if_exists(&record)?;
            }
        }
        Ok(())
    }
}

/// The checkpoint's entries by table name, as open reads them: an entry without a name is
/// corruption, and a later entry with the same name replaces an earlier one.
fn base_rows(base: &[JsonValue]) -> Result<BTreeMap<String, JsonValue>> {
    let mut rows = BTreeMap::new();
    for item in base {
        let name = item
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| DbError::Corruption("catalog entry has no name".into()))?;
        rows.insert(name.to_owned(), item.clone());
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    const AAD: &[u8] = b"ct:catalog:v1";

    fn plain_root(raw: &[u8]) -> Result<JsonValue> {
        json::parse(std::str::from_utf8(raw).map_err(|e| DbError::Corruption(e.to_string()))?)
    }

    fn entry(name: &str) -> JsonValue {
        let mut row = BTreeMap::new();
        row.insert("name".to_string(), JsonValue::String(name.into()));
        JsonValue::Object(row)
    }

    /// The table names a fresh open of `dir` reads: the root at `path` plus the records above
    /// its `catalog_seq`, sorted.
    fn reopened_names(dir: &Path, path: &Path) -> Vec<String> {
        let log = CatalogLog::new(dir, "tables");
        let root = plain_root(&fs::read(path).unwrap()).unwrap();
        let base = root.get("tables").and_then(JsonValue::as_array).unwrap();
        let mut names: Vec<String> = log
            .replay(&root, base, None)
            .unwrap()
            .iter()
            .map(|e| e.get("name").and_then(JsonValue::as_str).unwrap().to_owned())
            .collect();
        names.sort();
        names
    }

    /// an append takes its sequence before it writes its record. A fold that read the
    /// sequence in between would publish it in `catalog_seq` without the record, and delete or
    /// skip that record at the next open. The append lock orders the two: in 500 rounds of an
    /// append racing a fold, every appended name is found by a fresh open, and a final fold
    /// leaves no record and the same names.
    #[test]
    fn fold_racing_appends_never_loses_a_record() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "catalog_fold_race_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("catalog.json");
        let log = CatalogLog::new(&dir, "tables");
        let mut root = BTreeMap::new();
        root.insert("version".to_string(), JsonValue::Int(2));
        root.insert("tables".to_string(), JsonValue::Array(Vec::new()));
        log.checkpoint(&path, root, AAD, None).unwrap();
        let mut expected: Vec<String> = Vec::new();
        for round in 0..500 {
            let name = format!("t_{round}");
            let start = Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    start.wait();
                    log.append(&name, None, Some(entry(&name)), None).unwrap();
                });
                s.spawn(|| {
                    start.wait();
                    log.fold(&path, AAD, None, plain_root).unwrap();
                });
            });
            expected.push(name);
            expected.sort();
            assert_eq!(reopened_names(&dir, &path), expected, "round {round}");
            assert!(log.pending_count() <= 1, "round {round}: {}", log.pending_count());
        }
        log.fold(&path, AAD, None, plain_root).unwrap();
        assert_eq!(log.pending_count(), 0);
        assert!(log.records().unwrap().is_empty(), "a fold must remove every folded record");
        assert_eq!(reopened_names(&dir, &path), expected);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A fold never changes the sequence the next append takes, and leaves a record appended
    /// after it pending.
    #[test]
    fn fold_keeps_the_sequence_and_later_records() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "catalog_fold_seq_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("catalog.json");
        let log = CatalogLog::new(&dir, "tables");
        let mut root = BTreeMap::new();
        root.insert("version".to_string(), JsonValue::Int(2));
        root.insert("tables".to_string(), JsonValue::Array(vec![entry("base")]));
        log.checkpoint(&path, root, AAD, None).unwrap();
        log.append("a", None, Some(entry("a")), None).unwrap();
        log.append("base", None, None, None).unwrap();
        log.append("b", Some("a"), Some(entry("b")), None).unwrap();
        assert_eq!(log.pending_count(), 3);
        log.fold(&path, AAD, None, plain_root).unwrap();
        assert_eq!(log.pending_count(), 0);
        assert!(log.records().unwrap().is_empty());
        let folded = plain_root(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(folded.get("catalog_seq").and_then(JsonValue::as_u64), Some(3));
        assert_eq!(reopened_names(&dir, &path), ["b"]);
        log.append("c", None, Some(entry("c")), None).unwrap();
        let records = log.records().unwrap();
        assert_eq!(records.keys().copied().collect::<Vec<_>>(), [4]);
        assert_eq!(reopened_names(&dir, &path), ["b", "c"]);
        // Nothing to fold: the root is unchanged.
        log.fold(&path, AAD, None, plain_root).unwrap();
        let before = fs::read(&path).unwrap();
        log.fold(&path, AAD, None, plain_root).unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::remove_dir_all(&dir).unwrap();
    }
}
