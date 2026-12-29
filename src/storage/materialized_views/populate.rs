//! A private build, a pinned source snapshot and a bounded catch-up queue.
//! Only the snapshot cut and publication exclude writers of the same source.
use super::*;
use crate::query::executor::QueryExecutionContext;
use crate::storage::stateless_ingest::span_memory_bytes;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::thread::ThreadId;

#[derive(Default)]
struct GateCounters {
    readers: usize,
    writer: bool,
    /// Cuts waiting for the readers to leave. While one waits, new readers wait as well.
    waiting_cuts: usize,
    /// Reads held, per acquiring thread.
    holders: HashMap<ThreadId, usize>,
}

impl GateCounters {
    fn idle(&self) -> bool {
        self.readers == 0 && !self.writer && self.waiting_cuts == 0
    }
}

#[derive(Default)]
pub(super) struct Populations {
    serial: Mutex<()>,
    gates: Mutex<HashMap<MvSourceTable, GateCounters>>,
    gate_cv: Condvar,
    active: AtomicBool,
    queue: Mutex<Option<Queue>>,
}

pub(crate) struct SourceWriteGuard<'a> {
    populations: &'a Populations,
    source: MvSourceTable,
    /// The thread that took the read. The guard may be dropped on another thread.
    thread: ThreadId,
}

impl Drop for SourceWriteGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.populations.gates.lock()
            && let Some(c) = map.get_mut(&self.source)
        {
            c.readers = c.readers.saturating_sub(1);
            if let Some(held) = c.holders.get_mut(&self.thread) {
                *held = held.saturating_sub(1);
                if *held == 0 {
                    c.holders.remove(&self.thread);
                }
            }
            if c.idle() {
                map.remove(&self.source);
            }
            self.populations.gate_cv.notify_all();
        }
    }
}

pub(crate) struct SourceCutGuard<'a> {
    populations: &'a Populations,
    source: MvSourceTable,
}

impl Drop for SourceCutGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.populations.gates.lock()
            && let Some(c) = map.get_mut(&self.source)
        {
            c.writer = false;
            if c.idle() {
                map.remove(&self.source);
            }
            self.populations.gate_cv.notify_all();
        }
    }
}

enum Delta {
    Spans(Vec<Span>),
    Scores(Vec<EvalScore>),
    ScoreDeletes(Vec<(String, u64)>),
    Rows(Vec<CustomRow>, Option<(u64, u64)>, Option<String>),
}

struct Queue {
    source: MvSourceTable,
    ctx: QueryExecutionContext,
    bytes: usize,
    changes: Vec<Delta>,
    error: Option<DbError>,
}

impl Drop for Queue {
    fn drop(&mut self) {
        self.ctx.release_memory(self.bytes);
    }
}

impl Populations {
    pub(super) fn any(&self) -> bool {
        self.active.load(AtomicOrdering::Acquire)
    }

    fn normalize_source(source: &MvSourceTable) -> MvSourceTable {
        match source {
            MvSourceTable::Custom(t) => MvSourceTable::Custom(t.to_ascii_lowercase()),
            other => other.clone(),
        }
    }

    /// A writer waits while a cut holds the source or waits for it. A thread that already
    /// holds a read on the source does not wait for a waiting cut: that cut cannot go ahead
    /// before the thread's first read is released, so waiting would deadlock.
    fn acquire_read(&self, source: &MvSourceTable) -> Result<SourceWriteGuard<'_>> {
        let key = Self::normalize_source(source);
        let thread = std::thread::current().id();
        let mut map = self
            .gates
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        while map.get(&key).is_some_and(|c| {
            c.writer || (c.waiting_cuts > 0 && !c.holders.contains_key(&thread))
        }) {
            map = self
                .gate_cv
                .wait(map)
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        }
        let c = map.entry(key.clone()).or_default();
        c.readers += 1;
        *c.holders.entry(thread).or_default() += 1;
        Ok(SourceWriteGuard {
            populations: self,
            source: key,
            thread,
        })
    }

    /// A waiting cut holds back new writers of the source, so steady overlapping writers
    /// cannot delay the cut or the publish until the DDL deadline. Holding them back adds no
    /// wait cycle for writers that take their locks in the documented order (see
    /// `TrajectDb::memtable_flush_gate`): `s3_publish_lock`, then the erasure gate, then this
    /// gate, then the memtable flush gate, then `inner`. A writer blocked here then holds none
    /// of the later locks, and a writer that already holds this gate never waits for it again
    /// (see `acquire_read`). One known path breaks that order, so the gate is not deadlock-free
    /// as a whole: the LWW tombstone phase holds this gate (spans) and the flush gate, then
    /// feeds rollup views through `rollup_ingest_guard`, a read of `tde_transition_lock`, while
    /// `rotate_encryption_key` takes `tde_transition_lock` before the flush gate. With rollup
    /// views, an LWW batch and a key rotation can deadlock on those two locks whether or not a
    /// cut is waiting here. The wait still gives up when the DDL is cancelled or passes its
    /// deadline.
    fn acquire_write(
        &self,
        source: &MvSourceTable,
        ctx: &QueryExecutionContext,
    ) -> Result<SourceCutGuard<'_>> {
        let key = Self::normalize_source(source);
        let mut map = self
            .gates
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        map.entry(key.clone()).or_default().waiting_cuts += 1;
        let waited = loop {
            if map
                .get(&key)
                .is_none_or(|c| !c.writer && c.readers == 0)
            {
                break Ok(());
            }
            if let Err(e) = ctx.check() {
                break Err(e);
            }
            match self
                .gate_cv
                .wait_timeout(map, std::time::Duration::from_millis(50))
            {
                Ok((guard, _)) => map = guard,
                Err(poisoned) => {
                    let e = DbError::LockPoisoned(poisoned.to_string());
                    map = poisoned.into_inner().0;
                    break Err(e);
                }
            }
        };
        let c = map.entry(key.clone()).or_default();
        c.waiting_cuts = c.waiting_cuts.saturating_sub(1);
        match waited {
            Ok(()) => {
                c.writer = true;
                Ok(SourceCutGuard {
                    populations: self,
                    source: key,
                })
            }
            Err(e) => {
                // Writers held back by this cut wait without a timeout: wake them.
                if c.idle() {
                    map.remove(&key);
                }
                self.gate_cv.notify_all();
                Err(e)
            }
        }
    }

    pub(super) fn active(&self, source: &MvSourceTable) -> bool {
        self.active.load(AtomicOrdering::Acquire)
            && self
                .queue
                .lock()
                .is_ok_and(|q| q.as_ref().is_some_and(|p| p.source == *source))
    }

    fn capture(
        &self,
        source: &MvSourceTable,
        size: impl FnOnce() -> usize,
        capture: impl FnOnce() -> Delta,
    ) {
        if !self.active.load(AtomicOrdering::Acquire) {
            return;
        }
        let Ok(mut guard) = self.queue.lock() else {
            return;
        };
        let Some(queue) = guard.as_mut() else { return };
        if queue.source != *source || queue.error.is_some() {
            return;
        }
        let bytes = size();
        // A cancelled or over-budget DDL never fails a committed source write.
        match queue.ctx.reserve_memory(bytes) {
            Ok(()) => {
                queue.bytes += bytes;
                queue.changes.push(capture());
            }
            Err(e) => queue.error = Some(e),
        }
    }

    pub(super) fn capture_spans(&self, spans: &[Span]) {
        self.capture(
            &MvSourceTable::Spans,
            || spans.iter().map(span_memory_bytes).sum(),
            || Delta::Spans(spans.to_vec()),
        );
    }

    pub(super) fn capture_scores(&self, scores: &[EvalScore]) {
        self.capture(
            &MvSourceTable::Scores,
            || {
                scores
                    .iter()
                    .map(|r| std::mem::size_of::<EvalScore>() + r.encode_bin().len())
                    .sum()
            },
            || Delta::Scores(scores.to_vec()),
        );
    }

    pub(super) fn capture_score_deletes(&self, deletes: &[(String, u64)]) {
        if deletes.is_empty() {
            return;
        }
        self.capture(
            &MvSourceTable::Scores,
            || deletes.iter().map(|(k, _)| 40 + k.len()).sum(),
            || Delta::ScoreDeletes(deletes.to_vec()),
        );
    }

    pub(super) fn capture_rows_with_seq<R: std::borrow::Borrow<CustomRow>>(
        &self,
        table: &str,
        rows: &[R],
        seq_range: Option<(u64, u64)>,
        table_uuid: Option<&str>,
    ) {
        if self.active.load(AtomicOrdering::Acquire) {
            let uid = table_uuid.map(str::to_string);
            self.capture(
                &MvSourceTable::Custom(table.into()),
                || {
                    rows.iter()
                        .map(|r| {
                            r.borrow()
                                .iter()
                                .map(|(k, v)| 96 + k.len() + v.to_canonical_string().len())
                                .sum::<usize>()
                        })
                        .sum()
                },
                || {
                    Delta::Rows(
                        rows.iter().map(|r| r.borrow().clone()).collect(),
                        seq_range,
                        uid,
                    )
                },
            );
        }
    }
}

/// File in a staging folder that says which live files [`Population::publish`] is replacing.
const PUBLISH_INTENT_FILE: &str = "publish.intent";

/// Empty file next to it, written just before the first live file changes.
const PUBLISH_STARTED_FILE: &str = "publish.started";

/// What a publication is about to replace, written durably before it changes a live file.
///
/// The `created_ns` of a definition identifies it: it is taken from the clock when the
/// definition is built and is stored in its catalog row.
struct PublishIntent {
    view: String,
    new_created_ns: u64,
    /// `None` when the view did not exist before.
    previous_created_ns: Option<u64>,
    /// [`state_file_hash`] of the state file that the publication puts in place.
    new_state: String,
    had_state: bool,
    had_wal: bool,
}

/// Names of the damaged catalogs that opens set aside in `data_dir`.
fn set_aside_catalogs(data_dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(data_dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with("mv_catalog.json.corrupt.") {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

fn state_file_hash(bytes: &[u8]) -> String {
    crate::model::ids::Hash256(blake3::hash(bytes)).to_hex()
}

impl PublishIntent {
    fn write(&self, staging: &Path, data_dir: &Path) -> Result<()> {
        let mut doc = BTreeMap::new();
        doc.insert("view".into(), JsonValue::String(self.view.clone()));
        doc.insert("new_created_ns".into(), JsonValue::from_u64(self.new_created_ns));
        if let Some(ns) = self.previous_created_ns {
            doc.insert("previous_created_ns".into(), JsonValue::from_u64(ns));
        }
        doc.insert("new_state".into(), JsonValue::String(self.new_state.clone()));
        // Any other name that recovery finds is a catalog that was lost after this point.
        let set_aside = set_aside_catalogs(data_dir)?.into_iter().map(JsonValue::String);
        doc.insert("set_aside_catalogs".into(), JsonValue::Array(set_aside.collect()));
        doc.insert("had_state".into(), JsonValue::Bool(self.had_state));
        doc.insert("had_wal".into(), JsonValue::Bool(self.had_wal));
        atomic_write_bytes(
            &staging.join(PUBLISH_INTENT_FILE),
            JsonValue::Object(doc).to_canonical_string().as_bytes(),
        )
    }

    /// `None` when the folder has no intent, or one that cannot be read as a whole.
    fn read(staging: &Path) -> Result<Option<Self>> {
        let path = staging.join(PUBLISH_INTENT_FILE);
        if !path.try_exists()? {
            return Ok(None);
        }
        let raw = fs::read(&path)?;
        let Some(doc) = std::str::from_utf8(&raw).ok().and_then(|text| json::parse(text).ok())
        else {
            return Ok(None);
        };
        let flag = |key: &str| doc.get(key).and_then(JsonValue::as_bool);
        let (Some(view), Some(new_created_ns), Some(new_state), Some(had_state), Some(had_wal)) = (
            doc.get("view").and_then(JsonValue::as_str),
            doc.get("new_created_ns").and_then(JsonValue::as_u64),
            doc.get("new_state").and_then(JsonValue::as_str),
            flag("had_state"),
            flag("had_wal"),
        ) else {
            return Ok(None);
        };
        if validate_identifier(view).is_err() {
            return Ok(None);
        }
        Ok(Some(Self {
            view: view.to_string(),
            new_created_ns,
            previous_created_ns: doc.get("previous_created_ns").and_then(JsonValue::as_u64),
            new_state: new_state.to_string(),
            had_state,
            had_wal,
        }))
    }

    /// Put the replaced files back when the publication was not committed and nothing used the
    /// view since. The state file goes last, so this can be repeated after another crash.
    fn recover(
        &self,
        staging: &Path,
        states_dir: &Path,
        defs: &[MaterializedViewDef],
        active_kr: Option<&KeyRing>,
        catalog_lost: bool,
    ) -> Result<Recovery> {
        let def = defs.iter().find(|d| d.name == self.view);
        if def.is_none() && catalog_lost {
            return Ok(Recovery::CatalogLost);
        }
        if def.is_some_and(|d| d.created_ns == self.new_created_ns) {
            return Ok(Recovery::Settled);
        }
        let file = |dir: &Path, ext: &str| read_if_exists(&dir.join(format!("{}.{ext}", self.view)));
        let live_state = file(states_dir, "bin")?;
        let is_new = live_state.as_deref().is_some_and(|b| state_file_hash(b) == self.new_state);
        if is_new && self.unused_since(staging, states_dir, def, active_kr)? {
            for (had, ext) in [(self.had_wal, "wal"), (self.had_state, "bin")] {
                let file = format!("{}.{ext}", self.view);
                let (saved, live) = (staging.join(&file), states_dir.join(&file));
                if !had {
                    remove_file_if_exists(&live)?;
                } else if saved.try_exists()? {
                    fs::rename(saved, live)?;
                }
            }
            eprintln!(
                "[trajectdb] materialized view '{}': an interrupted CREATE ... POPULATE was rolled back",
                self.view
            );
        }
        let Some(def) = def else {
            if !states_dir.join(format!("{}.bin", self.view)).try_exists()? {
                // No open would clean up the identity runs of a view without a catalog row.
                cleanup_mv_seen_sst_files(states_dir, &self.view, &[])?;
            }
            return Ok(Recovery::Settled);
        };
        Ok(if self.is_unsettled(staging, states_dir, def)? {
            Recovery::Unsettled
        } else {
            Recovery::Settled
        })
    }

    /// Whether the live state file does not belong to `def`, the definition in the catalog. It
    /// only reads, so a read-only open and the end of [`Self::recover`] decide the same way. A
    /// read-only open cannot roll back first, so for it the new state is always unsettled.
    fn is_unsettled(
        &self,
        staging: &Path,
        states_dir: &Path,
        def: &MaterializedViewDef,
    ) -> Result<bool> {
        let file = format!("{}.bin", self.view);
        Ok(self.live_state_is_unsettled(
            read_if_exists(&states_dir.join(&file))?.as_deref(),
            read_if_exists(&staging.join(&file))?.as_deref(),
            staging.join(PUBLISH_STARTED_FILE).try_exists()?,
            def.created_ns,
        ))
    }

    fn live_state_is_unsettled(
        &self,
        live: Option<&[u8]>,
        saved: Option<&[u8]>,
        started: bool,
        created_ns: u64,
    ) -> bool {
        if created_ns == self.new_created_ns {
            return false;
        }
        if live.is_some_and(|b| state_file_hash(b) == self.new_state) {
            return true;
        }
        // The old state file is in place: it was put back, or never replaced.
        let is_old = match (live, saved) {
            (Some(live), Some(saved)) => live == saved,
            (_, None) => self.had_state || live.is_none(),
            (None, Some(_)) => false,
        };
        // Neither file is in place, so the view was written to after the publication started.
        !is_old && started && Some(created_ns) == self.previous_created_ns
    }

    /// Whether the files are as the interrupted publication left them. An earlier release does
    /// not know the staging folder. It opens the old definition with the new state, removes the
    /// identity runs of the old state and appends to the log.
    fn unused_since(
        &self,
        staging: &Path,
        states_dir: &Path,
        def: Option<&MaterializedViewDef>,
        active_kr: Option<&KeyRing>,
    ) -> Result<bool> {
        let log = format!("{}.wal", self.view);
        let live_log = read_if_exists(&states_dir.join(&log))?;
        let saved_log = read_if_exists(&staging.join(&log))?;
        if live_log.as_ref().is_some_and(|live| live.len() > MV_WAL_HEADER_LEN)
            && (saved_log.is_some() || !self.had_wal)
            && live_log != saved_log
        {
            return Ok(false);
        }
        let saved_state = staging.join(format!("{}.bin", self.view));
        let (Some(def), true) = (def, self.had_state) else {
            return Ok(true);
        };
        if !saved_state.try_exists()? {
            return Ok(false);
        }
        let mut old = LoadedMv::new(def.clone());
        match load_mv_state_file(&saved_state, &mut old, active_kr) {
            MvLoadOutcome::Loaded(()) => {
                for (seq, _) in &old.pending_runs {
                    if !mv_seen_sst_path(states_dir, &self.view, *seq).try_exists()? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            // The open handles a damaged file of the old view as always.
            MvLoadOutcome::LegacyCorrupt(_) => Ok(true),
            MvLoadOutcome::FailClosed(_) => Ok(false),
        }
    }
}

fn read_if_exists(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// What [`PublishIntent::recover`] found.
enum Recovery {
    /// The files belong to the definition in the catalog.
    Settled,
    /// The new state was in use under the old definition, so neither the live files nor the
    /// saved ones are right.
    Unsettled,
    /// The catalog that could tell was set aside as damaged.
    CatalogLost,
}

/// Whether a damaged catalog was set aside after the publication in `staging` began. An intent
/// without the list of earlier ones says nothing about that, so any of them counts.
fn catalog_lost_since_intent(data_dir: &Path, staging: &Path) -> Result<bool> {
    let known: Option<HashSet<String>> = fs::read(staging.join(PUBLISH_INTENT_FILE))
        .ok()
        .and_then(|raw| std::str::from_utf8(&raw).ok().and_then(|text| json::parse(text).ok()))
        .and_then(|doc| {
            let names = doc.get("set_aside_catalogs")?.as_array()?;
            names.iter().map(|name| name.as_str().map(str::to_string)).collect()
        });
    Ok(set_aside_catalogs(data_dir)?
        .iter()
        .any(|name| known.as_ref().is_none_or(|known| !known.contains(name))))
}

/// The staging folders of `CREATE ... POPULATE` statements in `states_dir`.
fn staging_folders(states_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut folders = Vec::new();
    for entry in fs::read_dir(states_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|n| n.starts_with(".populate-") && n.ends_with(".tmp"))
            && entry.file_type()?.is_dir()
        {
            folders.push(entry.path());
        }
    }
    Ok(folders)
}

/// The views whose state file does not belong to their definition because of an interrupted
/// publication, for a read-only open, which changes no file.
pub(super) fn find_interrupted_populate_views(
    states_dir: &Path,
    defs: &[MaterializedViewDef],
) -> Result<HashSet<String>> {
    let mut affected = HashSet::new();
    if !states_dir.try_exists()? {
        return Ok(affected);
    }
    for folder in staging_folders(states_dir)? {
        let Some(intent) = PublishIntent::read(&folder)? else {
            continue;
        };
        if let Some(def) = defs.iter().find(|def| def.name == intent.view)
            && intent.is_unsettled(&folder, states_dir, def)?
        {
            affected.insert(intent.view);
        }
    }
    Ok(affected)
}

/// Finish or undo every publication that a crash interrupted, and remove its staging folder.
/// Must run before any state file is read and before unreferenced identity runs are removed.
///
/// Without this, a crash after the new state was written and before the new definition was
/// committed leaves the old definition paired with the state of the new one. Returns the views
/// where that can no longer be undone, with their folders. The caller removes each folder with
/// [`remove_staging`] once it has dealt with the view.
pub(super) fn recover_interrupted_populate_dirs(
    data_dir: &Path,
    states_dir: &Path,
    defs: &[MaterializedViewDef],
    active_kr: Option<&KeyRing>,
) -> Result<Vec<(String, PathBuf)>> {
    let mut unsettled = Vec::new();
    for folder in staging_folders(states_dir)? {
        if let Some(intent) = PublishIntent::read(&folder)? {
            let catalog_lost = catalog_lost_since_intent(data_dir, &folder)?;
            match intent.recover(&folder, states_dir, defs, active_kr, catalog_lost)? {
                // The live files must be durable before the record that can restore them goes.
                Recovery::Settled => crate::storage::kernel_io::sync_dir(states_dir)?,
                Recovery::Unsettled => {
                    unsettled.push((intent.view, folder));
                    continue;
                }
                Recovery::CatalogLost => {
                    eprintln!(
                        "[trajectdb] kept '{}': the view catalog was lost, so this open cannot tell whether materialized view '{}' was published",
                        folder.display(),
                        intent.view
                    );
                    continue;
                }
            }
        }
        remove_staging(&folder);
    }
    Ok(unsettled)
}

/// Remove a staging folder. The record goes first. Should the rest stay behind, for example
/// because a file in it is still open, the next open must not undo later changes of the view.
pub(super) fn remove_staging(folder: &Path) {
    let _ = fs::remove_file(folder.join(PUBLISH_INTENT_FILE));
    if let Err(e) = fs::remove_dir_all(folder)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!(
            "[trajectdb] could not remove the staging folder '{}': {e}",
            folder.display()
        );
    }
}

/// Give `to` the content of `from`: a hard link, or a synced copy where the file system
/// cannot link. An existing `to` stays an error.
fn link_or_copy(from: &Path, to: &Path) -> Result<()> {
    #[cfg(test)]
    let linked = if REFUSE_HARD_LINKS.with(std::cell::Cell::get) {
        Err(std::io::ErrorKind::Unsupported.into())
    } else {
        fs::hard_link(from, to)
    };
    #[cfg(not(test))]
    let linked = fs::hard_link(from, to);
    match linked {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e.into()),
        Err(_) => {
            let mut source = fs::File::open(from)?;
            let mut target = OpenOptions::new().write(true).create_new(true).open(to)?;
            let copied = std::io::copy(&mut source, &mut target).and_then(|_| target.sync_all());
            if copied.is_err() {
                drop(target);
                let _ = fs::remove_file(to);
            }
            copied?;
            Ok(())
        }
    }
}

pub(crate) struct Population<'a> {
    catalog: &'a MaterializedViewCatalog,
    _serial: MutexGuard<'a, ()>,
    previous: Option<u64>,
    if_not_exists: bool,
    local: bool,
    caller_role: Option<String>,
    caller_is_admin: bool,
    caller_tenant_scope: Option<String>,
    staging: PathBuf,
    mv: Option<LoadedMv>,
    ctx: &'a QueryExecutionContext,
    kr: Option<KeyRing>,
    buffer_bytes: usize,
    /// The old files are not all back after a failed publication, so the next open needs the
    /// staging folder.
    keep_staging: bool,
}

impl MaterializedViewCatalog {
    pub(crate) fn source_write(&self, source: &MvSourceTable) -> Result<SourceWriteGuard<'_>> {
        self.populations.acquire_read(source)
    }
    /// Exclude every writer of `source` until the guard drops, without a catch-up queue.
    /// `CREATE ROLLUP VIEW` registers its view and pins its snapshot under this cut.
    pub(crate) fn source_cut(
        &self,
        source: &MvSourceTable,
        ctx: &QueryExecutionContext,
    ) -> Result<SourceCutGuard<'_>> {
        self.populations.acquire_write(source, ctx)
    }
    /// Outside a replicated apply, return `None` for a same-scope `IF NOT EXISTS` retry.
    /// A preceding POPULATE can publish the name while this one waits for the serial lock.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn begin_population_at_step<'a>(
        &'a self,
        def: MaterializedViewDef,
        replace: bool,
        if_not_exists: bool,
        ctx: &'a QueryExecutionContext,
        raft_step: Option<(u32, u64, u32)>,
        caller_role: Option<&str>,
        caller_is_admin: bool,
        caller_tenant_scope: Option<&str>,
    ) -> Result<Option<Population<'a>>> {
        Self::validate_definition(&def)?;
        #[cfg(test)]
        if let Some(hook) = BEFORE_SERIAL_LOCK_HOOK.with(|slot| slot.borrow_mut().take()) {
            hook(self);
        }
        let serial = self
            .populations
            .serial
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        ctx.check()?;
        // A replicated apply keeps the outcome its entry was proposed against.
        let local = !crate::engine::in_replicated_apply()
            && crate::cluster::multi_raft::current_raft_apply_entry().is_none();
        let if_not_exists = if_not_exists && !replace && local;
        let previous = {
            let guard = self
                .mvs
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let existing = guard.views.get(&def.name);
            if let Some(existing) = existing {
                if replace {
                    if local {
                        existing.def.check_owner_access(
                            caller_role,
                            caller_is_admin,
                            caller_tenant_scope,
                        )?;
                    }
                } else {
                    if local {
                        check_create_owner(
                            &def.name,
                            existing.def.owner_role.as_deref(),
                            existing.def.tenant_scope.as_deref(),
                            def.owner_role.as_deref(),
                            def.tenant_scope.as_deref(),
                        )?;
                    }
                    if if_not_exists {
                        return Ok(None);
                    }
                    return Err(DbError::InvalidArgument(format!(
                        "materialized view '{}' already exists",
                        def.name
                    )));
                }
            }
            existing.map(|m| m.generation)
        };
        let staging = self
            .states_dir
            .join(format!(".populate-{}.tmp", SpanId::new_random().to_hex()));
        fs::create_dir(&staging)?;
        let mut mv = LoadedMv::new(def);
        mv.legacy_canonical_def = self.canonical_non_finite_mode();
        if let Some((sid, ridx, step)) = raft_step {
            mv.record_raft_step(sid, ridx, step);
        }
        mv.wal_seq = now_unix_nanos();
        Ok(Some(Population {
            catalog: self,
            _serial: serial,
            previous,
            if_not_exists,
            local,
            caller_role: caller_role.map(str::to_string),
            caller_is_admin,
            caller_tenant_scope: caller_tenant_scope.map(str::to_string),
            staging,
            mv: Some(mv),
            ctx,
            kr: self.active_master_key_ring(),
            buffer_bytes: 0,
            keep_staging: false,
        }))
    }
}

impl<'a> Population<'a> {
    pub(crate) fn cut(&self) -> Result<SourceCutGuard<'a>> {
        let source = self.mv.as_ref().unwrap().def.source_table.clone();
        let p = &self.catalog.populations;
        let guard = p.acquire_write(&source, self.ctx)?;
        *p.queue
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))? = Some(Queue {
            source,
            ctx: self.ctx.clone(),
            changes: Vec::new(),
            bytes: 0,
            error: None,
        });
        p.active.store(true, AtomicOrdering::Release);
        Ok(guard)
    }

    fn spill(&mut self) -> Result<()> {
        let mv = self.mv.as_mut().unwrap();
        mv.wal_seq = mv.wal_seq.saturating_add(1);
        for old in mv
            .seen_store
            .spill(&self.staging, &mv.def.name, mv.wal_seq, self.kr.as_ref())?
        {
            remove_file_if_exists(&old)?;
        }
        self.ctx
            .release_memory(std::mem::take(&mut self.buffer_bytes));
        self.ctx.check()
    }

    pub(crate) fn spans(&mut self, spans: &[Span], winners: bool) -> Result<usize> {
        #[cfg(test)]
        fold_hook(self.ctx);
        let mut matched = 0;
        let mut remaining = spans;
        let mut groups = HashSet::new();
        let mut seen = Vec::new();
        while !remaining.is_empty() {
            self.ctx.check()?;
            let mv = self.mv.as_mut().unwrap();
            let n = remaining
                .len()
                .min(256)
                .min(SEEN_MEM_SPILL_THRESHOLD - mv.seen_store.mem_len());
            let (chunk, tail) = remaining.split_at(n);
            remaining = tail;
            let previous = if winners {
                HashMap::new()
            } else {
                mv.seen_store
                    .lookup_for_mv(chunk, mv.def.seen_lookup_combinations())
                    .read(self.kr.as_ref())
                    .map_err(|(_, e)| e)?
            };
            let canonical_mode = self.catalog.canonical_non_finite_mode();
            for sp in chunk {
                if mv.ingest_span_tracked(
                    sp,
                    &previous,
                    &mut groups,
                    &mut seen,
                    canonical_mode,
                ) {
                    matched += 1;
                }
                for (k, r) in seen.drain(..) {
                    let bytes = 192 + k.len() + r.group_key.len() + r.contribs.len() * 16;
                    self.ctx.reserve_memory(bytes)?;
                    self.buffer_bytes += bytes;
                }
                groups.clear();
            }
            let budget = self.ctx.max_memory_bytes;
            if mv.seen_store.mem_len() >= SEEN_MEM_SPILL_THRESHOLD
                || (budget > 0 && self.buffer_bytes >= budget / 4)
            {
                self.spill()?;
            }
        }
        Ok(matched)
    }

    pub(crate) fn scores(&mut self, scores: &[EvalScore]) -> Result<usize> {
        #[cfg(test)]
        fold_hook(self.ctx);
        let mut matched = 0;
        let mut remaining = scores;
        let mut groups = HashSet::new();
        let mut seen = Vec::new();
        while !remaining.is_empty() {
            self.ctx.check()?;
            if self.mv.as_ref().unwrap().seen_store.mem_len() >= SEEN_MEM_SPILL_THRESHOLD {
                self.spill()?;
            }
            let mv = self.mv.as_mut().unwrap();
            let n = remaining
                .len()
                .min(256)
                .min(SEEN_MEM_SPILL_THRESHOLD - mv.seen_store.mem_len());
            let (chunk, tail) = remaining.split_at(n);
            remaining = tail;
            let keys: Vec<Vec<u8>> = chunk
                .iter()
                .filter(|s| mv.def.score_matches_live_scope(s))
                .map(|s| s.lsm_key().into_bytes())
                .collect();
            let previous = mv
                .seen_store
                .lookup_keys(&keys)
                .read(self.kr.as_ref())
                .map_err(|(_, e)| e)?;
            let canonical_mode = self.catalog.canonical_non_finite_mode();
            for score in chunk {
                if mv.ingest_score_tracked(
                    score,
                    &previous,
                    &mut groups,
                    &mut seen,
                    canonical_mode,
                ) {
                    matched += 1;
                }
                for (k, r) in seen.drain(..) {
                    let bytes = 192 + k.len() + r.group_key.len() + r.contribs.len() * 16;
                    self.ctx.reserve_memory(bytes)?;
                    self.buffer_bytes += bytes;
                }
                groups.clear();
            }
            let budget = self.ctx.max_memory_bytes;
            if mv.seen_store.mem_len() >= SEEN_MEM_SPILL_THRESHOLD
                || (budget > 0 && self.buffer_bytes >= budget / 4)
            {
                self.spill()?;
            }
        }
        Ok(matched)
    }

    pub(crate) fn score_deletes(&mut self, deletes: &[(String, u64)]) -> Result<usize> {
        let mut matched = 0;
        let mut remaining = deletes;
        let mut groups = HashSet::new();
        let mut seen = Vec::new();
        while !remaining.is_empty() {
            self.ctx.check()?;
            if self.mv.as_ref().unwrap().seen_store.mem_len() >= SEEN_MEM_SPILL_THRESHOLD {
                self.spill()?;
            }
            let mv = self.mv.as_mut().unwrap();
            let n = remaining
                .len()
                .min(256)
                .min(SEEN_MEM_SPILL_THRESHOLD - mv.seen_store.mem_len());
            let (chunk, tail) = remaining.split_at(n);
            remaining = tail;
            let keys: Vec<Vec<u8>> = chunk.iter().map(|(k, _)| k.as_bytes().to_vec()).collect();
            let previous = mv
                .seen_store
                .lookup_keys(&keys)
                .read(self.kr.as_ref())
                .map_err(|(_, e)| e)?;
            for (lsm_key, ver) in chunk {
                if mv.retract_score_tombstone(lsm_key, *ver, &previous, &mut groups, &mut seen) {
                    matched += 1;
                }
                for (k, r) in seen.drain(..) {
                    let bytes = 192 + k.len() + r.group_key.len() + r.contribs.len() * 16;
                    self.ctx.reserve_memory(bytes)?;
                    self.buffer_bytes += bytes;
                }
                groups.clear();
            }
        }
        Ok(matched)
    }

    pub(crate) fn set_custom_applied_cursor(&mut self, seq: u64, table_uuid: Option<String>) {
        if let Some(mv) = self.mv.as_mut() {
            mv.init_custom_cursor(seq, table_uuid);
        }
    }

    pub(crate) fn rows(&mut self, rows: &[CustomRow]) -> Result<usize> {
        #[cfg(test)]
        fold_hook(self.ctx);
        let mut count = 0;
        let mv = self.mv.as_mut().unwrap();
        let canonical_mode = self.catalog.canonical_non_finite_mode();
        for chunk in rows.chunks(256) {
            self.ctx.check()?;
            for row in chunk {
                count += usize::from(
                    mv.ingest_row_returning_key(&CustomRowAccessor(row), canonical_mode)
                        .is_some(),
                );
            }
        }
        Ok(count)
    }

    /// Return false when an ordinary `CREATE ... IF NOT EXISTS` won the name during staging.
    pub(crate) fn publish(mut self) -> Result<bool> {
        self.spill()?;
        let catalog = self.catalog;
        let p = &catalog.populations;
        let _cut = p.acquire_write(&self.mv.as_ref().unwrap().def.source_table, self.ctx)?;
        p.active.store(false, AtomicOrdering::Release);
        let mut queue = p
            .queue
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .take()
            .expect("registered population");
        // From here until registration a source change is neither queued nor applied to
        // the new view, so every writer of this source must wait on `_cut`.
        #[cfg(test)]
        if let Some(hook) = PUBLISH_HOOK.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
        if let Some(e) = queue.error.take() {
            return Err(e);
        }
        for delta in queue.changes.drain(..) {
            match delta {
                Delta::Spans(rows) => self.spans(&rows, false)?,
                Delta::Scores(rows) => self.scores(&rows)?,
                Delta::ScoreDeletes(deletes) => self.score_deletes(&deletes)?,
                Delta::Rows(rows, seq_range, table_uuid) => {
                    let count = self.rows(&rows)?;
                    if let Some((start_seq, end_seq)) = seq_range
                        && let Some(mv) = self.mv.as_mut()
                    {
                        mv.advance_custom_cursor_for_batch(
                            start_seq,
                            end_seq,
                            table_uuid.as_deref(),
                        );
                    }
                    count
                }
            };
        }
        self.spill()?;
        let mut mv = self.mv.take().unwrap();
        let name = mv.def.name.clone();
        let mut previous_created_ns = None;
        let _io = catalog
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let _scores = catalog
            .score_io
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        {
            let guard = catalog
                .mvs
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            match (self.previous.as_ref(), guard.views.get(&name)) {
                (None, None) => {}
                (None, Some(current)) if self.if_not_exists => {
                    check_create_owner(
                        &name,
                        current.def.owner_role.as_deref(),
                        current.def.tenant_scope.as_deref(),
                        mv.def.owner_role.as_deref(),
                        mv.def.tenant_scope.as_deref(),
                    )?;
                    return Ok(false);
                }
                (Some(old), Some(current)) if *old == current.generation => {
                    if self.local {
                        current.def.check_owner_access(
                            self.caller_role.as_deref(),
                            self.caller_is_admin,
                            self.caller_tenant_scope.as_deref(),
                        )?;
                    }
                    mv.wal_seq = mv.wal_seq.max(current.wal_seq.saturating_add(1));
                    previous_created_ns = Some(current.def.created_ns);
                }
                _ => {
                    return Err(DbError::Conflict(
                        "materialized view changed during POPULATE".into(),
                    ));
                }
            }
        }
        mv.checkpoint_wal_seq = mv.wal_seq;
        let mut state = mv.encode_state_bin(catalog.canonical_non_finite_mode());
        if let Some(kr) = catalog.active_master_key_ring() {
            state = kr.encrypt(&mv_state_aad(&name), &state)?;
        }
        self.ctx.check()?;
        let old = [catalog.state_path(&name), catalog.wal_path(&name)];
        let mut had = [false; 2];
        for (path, had) in old.iter().zip(&mut had) {
            if path.try_exists()? {
                link_or_copy(path, &self.staging.join(path.file_name().unwrap()))?;
                *had = true;
            }
        }
        // From here on a crash is undone by `recover_interrupted_populate_dirs`.
        PublishIntent {
            view: name.clone(),
            new_created_ns: mv.def.created_ns,
            previous_created_ns,
            new_state: state_file_hash(&state),
            had_state: had[0],
            had_wal: had[1],
        }
        .write(&self.staging, &catalog.data_dir)?;
        crate::storage::kernel_io::sync_dir(&self.staging)?;
        crate::storage::kernel_io::sync_dir(&catalog.states_dir)?;
        let mut installed = Vec::new();
        let publish = (|| -> Result<()> {
            for handle in &mut mv.seen_store.runs {
                let run = Arc::make_mut(handle);
                let path = mv_seen_sst_path(&catalog.states_dir, &name, run.seq);
                link_or_copy(&run.path, &path)?;
                installed.push(path.clone());
                run.path = path;
            }
            atomic_write_bytes(&self.staging.join(PUBLISH_STARTED_FILE), b"")?;
            atomic_write_bytes(&catalog.state_path(&name), &state)?;
            catalog.reset_wal(&name)?;
            #[cfg(test)]
            if let Some(hook) = BEFORE_COMMIT_HOOK.with(|slot| slot.borrow_mut().take()) {
                hook();
            }
            catalog.persist_definition(&mv)
        })();
        if let Err(e) = publish {
            // The state file goes last. Until it is back, the next open can finish this.
            self.keep_staging = true;
            for path in old.iter().rev() {
                let saved = self.staging.join(path.file_name().unwrap());
                if saved.try_exists()? {
                    fs::rename(saved, path)?;
                } else {
                    remove_file_if_exists(path)?;
                }
            }
            for path in installed {
                remove_file_if_exists(&path)?;
            }
            self.keep_staging = false;
            return Err(e);
        }
        let _ = cleanup_mv_seen_sst_files(&catalog.states_dir, &name, &mv.seen_store.runs);
        let mut guard = catalog
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.remove(&name);
        if mv.def.source_table == MvSourceTable::Spans {
            catalog
                .span_coverage_valid
                .store(true, AtomicOrdering::Release);
        }
        guard.insert(mv);
        catalog.update_source_counts(&guard);
        Ok(true)
    }
}

impl Drop for Population<'_> {
    fn drop(&mut self) {
        let p = &self.catalog.populations;
        p.active.store(false, AtomicOrdering::Release);
        if let Ok(mut queue) = p.queue.lock() {
            queue.take();
        }
        self.ctx.release_memory(self.buffer_bytes);
        if !self.keep_staging {
            remove_staging(&self.staging);
        }
    }
}

#[cfg(test)]
type FoldHook = Box<dyn FnOnce(usize)>;

#[cfg(test)]
type PublishHook = Box<dyn FnOnce()>;

#[cfg(test)]
type SerialLockHook = Box<dyn FnOnce(&MaterializedViewCatalog)>;

#[cfg(test)]
thread_local! {
    static FOLD_HOOK: std::cell::RefCell<Option<FoldHook>> = const { std::cell::RefCell::new(None) };
    static PUBLISH_HOOK: std::cell::RefCell<Option<PublishHook>> = const { std::cell::RefCell::new(None) };
    /// Runs after the new files are in place and before the catalog row is written.
    static BEFORE_COMMIT_HOOK: std::cell::RefCell<Option<PublishHook>> =
        const { std::cell::RefCell::new(None) };
    /// Stands in for a file system without hard links.
    static REFUSE_HARD_LINKS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BEFORE_SERIAL_LOCK_HOOK: std::cell::RefCell<Option<SerialLockHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn fold_hook(ctx: &QueryExecutionContext) {
    if let Some(hook) = FOLD_HOOK.with(|slot| slot.borrow_mut().take()) {
        hook(ctx.used_bytes.load(AtomicOrdering::Relaxed));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DbConfig, TrajectDb};
    use std::{sync::mpsc, thread, time::Duration};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            Self(std::env::temp_dir().join(format!(
                "tdb_mv_{tag}_{}",
                SpanId::new_random().to_hex()
            )))
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            // Lock files are held without sharing on Windows, and an open creates them again.
            if entry.file_name().to_string_lossy().ends_with(".lock") {
                continue;
            }
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    /// Run `f` and leave in `crashed` a copy of `live` as a crash would leave it: the files of
    /// the new view are in place and its catalog row is not written yet.
    fn with_crash_copy<R>(live: &Path, crashed: &Path, f: impl FnOnce() -> R) -> R {
        let (from, to) = (live.to_path_buf(), crashed.to_path_buf());
        BEFORE_COMMIT_HOOK.with(|slot| {
            slot.replace(Some(Box::new(move || copy_tree(&from, &to))));
        });
        let out = f();
        assert!(
            BEFORE_COMMIT_HOOK.with(|slot| slot.borrow().is_none()),
            "the statement must reach the commit of its catalog row"
        );
        out
    }

    fn files_starting_with(data_dir: &Path, prefix: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(data_dir.join("mv_states"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(prefix))
            .collect();
        names.sort();
        names
    }

    fn crash_test_span(n: u8, model: &str, cost: f64) -> Span {
        Span {
            trace_id: TraceId([n; 16]),
            span_id: SpanId([n; 8]),
            name: "op".into(),
            model: model.into(),
            cost_usd: cost,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_100_000_000,
            ..Default::default()
        }
    }

    const OLD_VIEW: &str = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
    const NEW_VIEW: &str = "CREATE OR REPLACE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT name, sumState(cost_usd) AS c FROM spans GROUP BY name";
    const READ_OLD: &str = "SELECT model, countMerge(c) FROM m_t GROUP BY model";
    const READ_NEW: &str = "SELECT name, sumMerge(c) FROM m_t GROUP BY name";

    fn old_rows() -> Vec<Vec<JsonValue>> {
        vec![vec![JsonValue::String("m1".into()), JsonValue::Int(2)]]
    }

    fn new_rows() -> Vec<Vec<JsonValue>> {
        vec![vec![JsonValue::String("op".into()), JsonValue::Float(3.0)]]
    }

    /// A database whose view `m` has a checkpoint with one span and a log with another.
    fn db_with_old_view(dir: &Path) -> TrajectDb {
        let db = TrajectDb::open(DbConfig::new(dir)).unwrap();
        db.ingest_spans(vec![crash_test_span(1, "m1", 1.0)]).unwrap();
        db.flush().unwrap();
        db.query(OLD_VIEW).unwrap();
        db.ingest_spans(vec![crash_test_span(2, "m1", 2.0)]).unwrap();
        db
    }

    #[test]
    fn test_populate_replace_crash_before_catalog_commit_does_not_pair_old_def_with_new_state() {
        let (live, crashed) = (TestDir::new("crash_live"), TestDir::new("crash_copy"));
        let db = db_with_old_view(&live.0);
        let old_runs = files_starting_with(&live.0, "m.seen.");
        with_crash_copy(&live.0, &crashed.0, || db.query(NEW_VIEW).unwrap());
        assert_eq!(db.query(READ_NEW).unwrap().rows, new_rows());
        drop(db);
        assert!(files_starting_with(&live.0, ".populate-").is_empty());
        assert_eq!(files_starting_with(&crashed.0, ".populate-").len(), 1);

        for open in 1..=2 {
            let db = TrajectDb::open(DbConfig::new(&crashed.0)).unwrap();
            assert_eq!(db.query(READ_OLD).unwrap().rows, old_rows(), "open {open}");
            assert!(files_starting_with(&crashed.0, ".populate-").is_empty());
            if open == 1 {
                assert_eq!(
                    files_starting_with(&crashed.0, "m.seen."),
                    old_runs,
                    "only the identity runs of the old view stay"
                );
            }
        }
        for open in 1..=2 {
            let db = TrajectDb::open(DbConfig::new(&crashed.0)).unwrap();
            if open == 1 {
                db.query(NEW_VIEW).unwrap();
            }
            assert_eq!(db.query(READ_NEW).unwrap().rows, new_rows(), "open {open}");
        }
    }

    #[test]
    fn replicated_populate_replace_crash_runs_the_entry_again() {
        use crate::cluster::apply_level::ApplyLevelScope;
        use crate::cluster::multi_raft::with_raft_apply_entry_for_test;
        for level in 1..=3 {
            let (live, crashed) = (TestDir::new("entry_live"), TestDir::new("entry_copy"));
            let db = db_with_old_view(&live.0);
            let apply = |db: &TrajectDb| {
                with_raft_apply_entry_for_test(0, 77, || {
                    let _level = ApplyLevelScope::enter(level);
                    db.query(NEW_VIEW).unwrap();
                });
            };
            let applied = |db: &TrajectDb| {
                (0..=2).any(|step| db.mv_catalog().is_mv_raft_step_applied("m", 0, 77, step))
            };
            assert!(!applied(&db), "level {level}");
            with_crash_copy(&live.0, &crashed.0, || apply(&db));
            assert!(applied(&db), "level {level}");
            let without_crash = db.query(READ_NEW).unwrap().rows;
            assert_eq!(without_crash, new_rows(), "level {level}");

            let db = TrajectDb::open(DbConfig::new(&crashed.0)).unwrap();
            assert!(!applied(&db), "level {level}: the entry did not finish before the crash");
            apply(&db);
            assert!(applied(&db), "level {level}");
            assert_eq!(db.query(READ_NEW).unwrap().rows, without_crash, "level {level}");
        }
    }

    fn model_view(name: &str, created_ns: u64) -> MaterializedViewDef {
        let mut def = MaterializedViewDef::new(
            name,
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("model".into())],
            None,
            vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "")],
        );
        def.created_ns = created_ns;
        def
    }

    /// The `.bin` and `.wal` of a view that holds one span of `model`.
    fn files_of_view(def: &MaterializedViewDef, model: &str) -> [Vec<u8>; 2] {
        let dir = TestDir::new("files");
        let cat = MaterializedViewCatalog::open(&dir.0).unwrap();
        cat.create_mv(def.clone(), false).unwrap();
        cat.on_spans_ingested(&[crash_test_span(7, model, 1.0)]).unwrap();
        let guard = cat.mvs.read().unwrap();
        let state = guard.views[&def.name].encode_state_with_runs(&[], false);
        [state, fs::read(cat.wal_path(&def.name)).unwrap()]
    }

    #[test]
    fn publish_intent_crash_recovery_handles_uncommitted_same_sql_orphan_and_committed_dirs() {
        let dir = TestDir::new("intent");
        let states = dir.0.join("mv_states");
        // The definition in the catalog, the new definition, the created_ns of the previous
        // one, and the state that must be there afterwards.
        let mut other_sql = model_view("other_sql", 1_500);
        other_sql.where_filter = Some(MvFilter::IsNotEmpty("model".into()));
        let cases = [
            (model_view("other_sql", 1_000), other_sql, Some(1_000), "old"),
            (model_view("same_sql", 2_000), model_view("same_sql", 2_500), Some(2_000), "old"),
            (model_view("committed", 3_500), model_view("committed", 3_500), Some(3_000), "new"),
            (model_view("replaced_later", 4_900), model_view("replaced_later", 4_500), Some(4_000), "new"),
            (model_view("created_later", 5_900), model_view("created_later", 5_500), None, "new"),
            (model_view("no_intent", 6_000), model_view("no_intent", 6_500), Some(6_000), "new"),
            (model_view("torn_intent", 7_000), model_view("torn_intent", 7_500), Some(7_000), "new"),
            (model_view("half_restored", 8_000), model_view("half_restored", 8_500), Some(8_000), "old"),
            // The crash came before the first live file changed, and the view went on.
            (model_view("lived_on", 8_600), model_view("lived_on", 8_700), Some(8_600), "new"),
            // The view was used after the crash, by a release that ignores the folder.
            (model_view("rewritten", 9_000), model_view("rewritten", 9_100), Some(9_000), "new"),
            (model_view("log_went_on", 9_200), model_view("log_went_on", 9_300), Some(9_200), "new"),
            // The crash came while the catalog was missing. It is back now.
            (model_view("catalog_back", 9_400), model_view("catalog_back", 9_500), None, "old"),
        ];
        {
            let cat = MaterializedViewCatalog::open(&dir.0).unwrap();
            for (row, ..) in &cases {
                cat.create_mv(row.clone(), false).unwrap();
            }
        }
        for (row, new_def, previous_created_ns, _) in &cases {
            let name = row.name.as_str();
            let staging = states.join(format!(".populate-{name}.tmp"));
            fs::create_dir(&staging).unwrap();
            let old_files = files_of_view(row, "old");
            let new_files = files_of_view(new_def, "new");
            let new_state = match name {
                "replaced_later" | "created_later" | "lived_on" | "rewritten" => {
                    state_file_hash(b"a state file that was replaced since")
                }
                _ => state_file_hash(&new_files[0]),
            };
            if name != "lived_on" {
                fs::write(staging.join(PUBLISH_STARTED_FILE), b"").unwrap();
            }
            for ((ext, old), new) in ["bin", "wal"].iter().zip(old_files).zip(new_files) {
                let file = format!("{name}.{ext}");
                if name == "half_restored" && *ext == "wal" {
                    // The earlier recovery stopped between the two files.
                    fs::write(states.join(file), old).unwrap();
                    continue;
                }
                // Every publication starts a new log.
                let new = if *ext == "wal" && name != "log_went_on" {
                    new[..MV_WAL_HEADER_LEN].to_vec()
                } else {
                    new
                };
                fs::write(states.join(&file), new).unwrap();
                if name != "created_later" {
                    fs::write(staging.join(&file), old).unwrap();
                }
            }
            match name {
                "no_intent" => {}
                "torn_intent" => {
                    fs::write(staging.join(PUBLISH_INTENT_FILE), b"{\"view\":\"torn_in").unwrap();
                }
                _ => PublishIntent {
                    view: name.into(),
                    new_created_ns: new_def.created_ns,
                    previous_created_ns: *previous_created_ns,
                    new_state,
                    had_state: name != "created_later",
                    had_wal: name != "created_later",
                }
                .write(&staging, &dir.0)
                .unwrap(),
            }
        }
        // A first CREATE ... POPULATE that never got a catalog row.
        let staging = states.join(".populate-orphan.tmp");
        fs::create_dir(&staging).unwrap();
        for file in ["orphan.bin", "orphan.seen.9.sst"] {
            fs::write(states.join(file), b"not committed").unwrap();
        }
        init_mv_wal_file(&states.join("orphan.wal")).unwrap();
        PublishIntent {
            view: "orphan".into(),
            new_created_ns: 9_000,
            previous_created_ns: None,
            new_state: state_file_hash(b"not committed"),
            had_state: false,
            had_wal: false,
        }
        .write(&staging, &dir.0)
        .unwrap();
        // The staging folder of another subsystem has a similar name.
        let foreign = states.join("populate-notes");
        fs::create_dir(&foreign).unwrap();

        for open in 1..=2 {
            let cat = MaterializedViewCatalog::open(&dir.0).unwrap();
            assert!(files_starting_with(&dir.0, ".populate-").is_empty(), "open {open}");
            assert!(files_starting_with(&dir.0, "orphan").is_empty(), "open {open}");
            assert!(foreign.is_dir());
            for (row, _, _, expected) in &cases {
                let _entry = crate::cluster::apply_level::ApplyLevelScope::enter(3);
                let rows = cat.query_mv_rows(&row.name).unwrap();
                assert_eq!(rows.len(), 1, "open {open}: {}", row.name);
                assert_eq!(
                    rows[0].group_keys["model"],
                    JsonValue::String((*expected).into()),
                    "open {open}: {}",
                    row.name
                );
            }
        }
    }

    /// What an earlier release does with a folder it does not know: it opens the old definition
    /// with the new state and removes the identity runs that only the old state names.
    fn used_by_an_earlier_release(crashed: &Path) {
        let states = crashed.join("mv_states");
        let staging = states.join(files_starting_with(crashed, ".populate-").remove(0));
        let mut old = LoadedMv::new(model_view("m", 1));
        let key_ring = KeyRing::new(1, [0x4D; 32]);
        let loaded = load_mv_state_file(&staging.join("m.bin"), &mut old, None);
        if !matches!(loaded, MvLoadOutcome::Loaded(())) {
            let loaded = load_mv_state_file(&staging.join("m.bin"), &mut old, Some(&key_ring));
            assert!(matches!(loaded, MvLoadOutcome::Loaded(())));
        }
        assert!(!old.pending_runs.is_empty(), "the old view needs identity runs");
        for (seq, _) in old.pending_runs {
            fs::remove_file(mv_seen_sst_path(&states, "m", seq)).unwrap();
        }
    }

    /// Putting back a state file whose identity runs are gone would stop the open for good on
    /// an encrypted database.
    #[test]
    fn an_earlier_release_in_between_never_stops_the_open() {
        for key_ring in [None, Some(KeyRing::new(1, [0x4D; 32]))] {
            let open = |dir: &Path| {
                let mut cfg = DbConfig::new(dir);
                cfg.key_ring = key_ring.clone();
                TrajectDb::open(cfg).unwrap()
            };
            let (live, crashed) = (TestDir::new("earlier_live"), TestDir::new("earlier_copy"));
            let db = open(&live.0);
            db.ingest_spans(vec![crash_test_span(1, "m1", 1.0), crash_test_span(2, "m1", 2.0)])
                .unwrap();
            db.query(OLD_VIEW).unwrap();
            with_crash_copy(&live.0, &crashed.0, || db.query(NEW_VIEW).unwrap());
            used_by_an_earlier_release(&crashed.0);
            for _ in 0..2 {
                let db = open(&crashed.0);
                assert!(files_starting_with(&crashed.0, ".populate-").is_empty());
                assert!(db.mv_catalog().get_mv("m").unwrap().is_some());
            }
            let db = open(&crashed.0);
            db.query(NEW_VIEW).unwrap();
            assert_eq!(db.query(READ_NEW).unwrap().rows, new_rows());
        }
    }

    #[test]
    fn a_view_used_after_the_crash_refuses_reads_until_rebuilt() {
        let (live, crashed) = (TestDir::new("used_live"), TestDir::new("used_copy"));
        let db = TrajectDb::open(DbConfig::new(&live.0)).unwrap();
        db.ingest_spans(vec![crash_test_span(1, "m1", 1.0), crash_test_span(2, "m1", 2.0)])
            .unwrap();
        db.query(OLD_VIEW).unwrap();
        with_crash_copy(&live.0, &crashed.0, || db.query(NEW_VIEW).unwrap());
        used_by_an_earlier_release(&crashed.0);
        for open in 1..=2 {
            let db = TrajectDb::open(DbConfig::new(&crashed.0)).unwrap();
            let err = db.query(READ_OLD).unwrap_err().to_string();
            assert!(err.contains("corrupted or incomplete state"), "open {open}: {err}");
            let _entry = crate::cluster::apply_level::ApplyLevelScope::enter(3);
            db.mv_catalog().query_mv_rows("m").unwrap();
        }
        let db = TrajectDb::open(DbConfig::new(&crashed.0)).unwrap();
        db.query(NEW_VIEW).unwrap();
        assert_eq!(db.query(READ_NEW).unwrap().rows, new_rows());
    }

    /// `SHOW VIEWS` and `system.tables` say why a view has no row count, and ask for a rebuild
    /// only when that helps. What an entry reads from them stays as it was.
    #[test]
    fn listings_give_the_reason_for_an_unreadable_view() {
        use crate::cluster::apply_level::ApplyLevelScope;
        let dir = TestDir::new("listing");
        let db = db_with_old_view(&dir.0);
        let listed = || {
            let shown = db.query("SHOW VIEWS").unwrap().rows.remove(0);
            let table = db
                .query("SELECT total_rows, comment FROM system.tables WHERE name = 'm'")
                .unwrap()
                .rows
                .remove(0);
            assert_eq!(shown[1], table[0], "both listings agree");
            let text = |value: &JsonValue| value.as_str().unwrap().to_string();
            (table[0].clone(), text(&shown[3]), text(&table[1]))
        };
        let (rows, shown, comment) = listed();
        assert_eq!((rows, comment.as_str()), (JsonValue::Int(1), ""));
        assert!(!shown.contains("UNAVAILABLE"), "{shown}");

        let cat = db.mv_catalog();
        cat.span_rebuild_pending.store(true, AtomicOrdering::Release);
        let (rows, shown, comment) = listed();
        cat.span_rebuild_pending.store(false, AtomicOrdering::Release);
        assert_eq!(rows, JsonValue::Null);
        for text in [shown, comment] {
            assert!(text.contains("UNAVAILABLE: ") && !text.contains("REBUILD REQUIRED"), "{text}");
        }

        cat.mvs.write().unwrap().views.get_mut("m").unwrap().state_corrupt = true;
        let (rows, shown, comment) = listed();
        assert_eq!(rows, JsonValue::Null);
        for text in [shown, comment] {
            assert_eq!(text.matches("UNAVAILABLE - REBUILD REQUIRED").count(), 1, "{text}");
        }
        for level in 1..=3 {
            let _entry = ApplyLevelScope::enter(level);
            let (rows, shown, comment) = listed();
            assert_eq!((rows, comment.as_str()), (JsonValue::Int(0), ""), "level {level}");
            assert!(!shown.contains("UNAVAILABLE"), "level {level}: {shown}");
        }
        let described = db.query("DESCRIBE system.tables").unwrap().rows;
        let total_rows = described.iter().find(|r| r[0].as_str() == Some("total_rows")).unwrap();
        assert_eq!(total_rows[1].as_str(), Some("Nullable(UInt64)"));
    }

    /// Without the catalog nobody can tell whether a publication was committed, so its files
    /// and its folder wait for the operator who puts the catalog back.
    #[test]
    fn a_lost_catalog_keeps_the_files_of_an_interrupted_publication() {
        let dir = TestDir::new("lost_catalog");
        let def = model_view("m", 1_000);
        drop(MaterializedViewCatalog::open(&dir.0).unwrap());
        let states = dir.0.join("mv_states");
        let files = files_of_view(&def, "kept");
        let staging = states.join(".populate-m.tmp");
        fs::create_dir(&staging).unwrap();
        for (ext, bytes) in ["bin", "wal"].iter().zip(&files) {
            fs::write(states.join(format!("m.{ext}")), bytes).unwrap();
        }
        PublishIntent {
            view: "m".into(),
            new_created_ns: 1_000,
            previous_created_ns: None,
            new_state: state_file_hash(&files[0]),
            had_state: false,
            had_wal: false,
        }
        .write(&staging, &dir.0)
        .unwrap();
        let catalog = dir.0.join("mv_catalog.json");
        fs::write(&catalog, b"{ not a catalog").unwrap();
        for open in 1..=3 {
            drop(MaterializedViewCatalog::open(&dir.0).unwrap());
            assert!(!catalog.exists(), "open {open}");
            assert_eq!(fs::read(states.join("m.bin")).unwrap(), files[0], "open {open}");
            assert!(staging.join(PUBLISH_INTENT_FILE).exists(), "open {open}");
        }
        let saved = TestDir::new("saved_catalog");
        MaterializedViewCatalog::open(&saved.0).unwrap().create_mv(def, false).unwrap();
        fs::copy(saved.0.join("mv_catalog.json"), &catalog).unwrap();
        let cat = MaterializedViewCatalog::open(&dir.0).unwrap();
        assert_eq!(cat.query_mv_rows("m").unwrap().len(), 1);
        assert!(!staging.exists());
    }

    #[test]
    fn populate_crash_recovery_with_infinite_filter_and_encryption() {
        use crate::cluster::apply_level::ApplyLevelScope;
        use crate::cluster::multi_raft::with_raft_apply_entry_for_test;
        let old = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT model, countState() AS c FROM spans WHERE cost_usd < 1e999 GROUP BY model";
        let new = "CREATE OR REPLACE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT name, sumState(cost_usd) AS c FROM spans WHERE cost_usd < 1e999 GROUP BY name";
        for key_ring in [None, Some(KeyRing::new(1, [0x4D; 32]))] {
            // Level 1 stores the infinity of the filter as canonical JSON, which has none.
            for level in [None, Some(1)] {
                let tag = format!("encrypted={} level={level:?}", key_ring.is_some());
                let open = |dir: &Path| {
                    let mut cfg = DbConfig::new(dir);
                    cfg.key_ring = key_ring.clone();
                    TrajectDb::open(cfg).unwrap_or_else(|e| panic!("{tag}: {e}"))
                };
                let run = |db: &TrajectDb, index: u64, sql: &str| match level {
                    None => {
                        db.query(sql).unwrap();
                    }
                    Some(level) => with_raft_apply_entry_for_test(0, index, || {
                        let _level = ApplyLevelScope::enter(level);
                        db.query(sql).unwrap();
                    }),
                };
                let (live, crashed) = (TestDir::new("inf_live"), TestDir::new("inf_copy"));
                let db = open(&live.0);
                db.ingest_spans(vec![
                    crash_test_span(1, "m1", 1.0),
                    crash_test_span(2, "m1", 2.0),
                ])
                .unwrap();
                run(&db, 5, old);
                let filter = db.mv_catalog().get_mv("m").unwrap().unwrap().where_filter;
                assert!(format!("{filter:?}").contains("inf"), "{tag}: {filter:?}");
                with_crash_copy(&live.0, &crashed.0, || run(&db, 6, new));
                assert_eq!(db.query(READ_NEW).unwrap().rows, new_rows(), "{tag}");
                drop(db);

                let db = open(&crashed.0);
                assert_eq!(db.query(READ_OLD).unwrap().rows, old_rows(), "{tag}");
                run(&db, 6, new);
                assert_eq!(db.query(READ_NEW).unwrap().rows, new_rows(), "{tag}");
            }
        }
    }

    fn all_files(folder: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut folders = vec![folder.to_path_buf()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    files.insert(path.clone(), fs::read(path).unwrap());
                }
            }
        }
        files
    }

    #[test]
    fn read_only_open_keeps_populate_folders() {
        let (live, crashed) = (TestDir::new("ro_live"), TestDir::new("ro_copy"));
        let db = db_with_old_view(&live.0);
        with_crash_copy(&live.0, &crashed.0, || db.query(NEW_VIEW).unwrap());
        drop(db);
        let before = all_files(&crashed.0);
        assert!(before.keys().any(|p| p.ends_with(PUBLISH_INTENT_FILE)));
        let read_only =
            MaterializedViewCatalog::open_with_keyring_opts(&crashed.0, None, true).unwrap();
        let err = read_only.query_mv_rows("m").unwrap_err().to_string();
        assert!(err.contains("corrupted or incomplete state"), "{err}");
        drop(read_only);
        assert_eq!(all_files(&crashed.0), before, "a read-only open changes no file");
        let db = TrajectDb::open(DbConfig::new(&crashed.0)).unwrap();
        assert_eq!(db.query(READ_OLD).unwrap().rows, old_rows());
    }

    /// An earlier release went on with the new state under the old definition and wrote a
    /// checkpoint, so the live state file is neither the new nor the saved one. A read-only open
    /// refuses the view like a writable one.
    #[test]
    fn read_only_open_refuses_a_view_that_an_earlier_release_checkpointed() {
        let (live, crashed) = (TestDir::new("ro_used_live"), TestDir::new("ro_used_copy"));
        let db = db_with_old_view(&live.0);
        with_crash_copy(&live.0, &crashed.0, || db.query(NEW_VIEW).unwrap());
        drop(db);
        used_by_an_earlier_release(&crashed.0);

        let states = crashed.0.join("mv_states");
        let staging = states.join(files_starting_with(&crashed.0, ".populate-").remove(0));
        let state = states.join("m.bin");
        let mut mv = LoadedMv::new(model_view("m", 1));
        assert!(matches!(load_mv_state_file(&state, &mut mv, None), MvLoadOutcome::Loaded(())));
        let runs: Vec<_> = std::mem::take(&mut mv.pending_runs)
            .into_iter()
            .map(|(seq, level)| {
                let path = mv_seen_sst_path(&states, "m", seq);
                let mut run = SeenSstHandle::open("m", path, seq, None).unwrap();
                run.level = level;
                Arc::new(run)
            })
            .collect();
        mv.wal_seq += 1;
        fs::write(&state, mv.encode_state_with_runs(&runs, false)).unwrap();
        let intent = PublishIntent::read(&staging).unwrap().unwrap();
        let checkpoint = fs::read(&state).unwrap();
        assert_ne!(state_file_hash(&checkpoint), intent.new_state);
        assert_ne!(checkpoint, fs::read(staging.join("m.bin")).unwrap());

        let before = all_files(&crashed.0);
        for open in 1..=2 {
            let cat =
                MaterializedViewCatalog::open_with_keyring_opts(&crashed.0, None, true).unwrap();
            let err = cat.query_mv_rows("m").unwrap_err().to_string();
            assert!(err.contains("corrupted or incomplete state"), "open {open}: {err}");
            drop(cat);
            assert_eq!(all_files(&crashed.0), before, "open {open} changes no file");
        }
        let cat = MaterializedViewCatalog::open(&crashed.0).unwrap();
        let err = cat.query_mv_rows("m").unwrap_err().to_string();
        assert!(err.contains("corrupted or incomplete state"), "writable: {err}");
    }

    /// Only a catalog that was set aside after the publication began can have lost its row. The
    /// time in the name does not matter: the clock may have been set back in between.
    #[test]
    fn only_a_catalog_lost_after_the_intent_keeps_a_first_create() {
        for lost_later in [false, true] {
            let dir = TestDir::new("set_aside_catalog");
            let states = dir.0.join("mv_states");
            fs::create_dir_all(&states).unwrap();
            fs::write(dir.0.join(format!("mv_catalog.json.corrupt.{}", u64::MAX)), b"old").unwrap();
            let staging = states.join(".populate-new_mv.tmp");
            fs::create_dir(&staging).unwrap();
            let state = b"new state from an interrupted first create".to_vec();
            fs::write(states.join("new_mv.bin"), &state).unwrap();
            fs::write(staging.join(PUBLISH_STARTED_FILE), b"").unwrap();
            PublishIntent {
                view: "new_mv".into(),
                new_created_ns: 2_000,
                previous_created_ns: None,
                new_state: state_file_hash(&state),
                had_state: false,
                had_wal: false,
            }
            .write(&staging, &dir.0)
            .unwrap();
            if lost_later {
                fs::write(dir.0.join("mv_catalog.json.corrupt.1"), b"lost").unwrap();
            }
            let unsettled = recover_interrupted_populate_dirs(&dir.0, &states, &[], None).unwrap();
            assert!(unsettled.is_empty());
            assert_eq!(staging.exists(), lost_later);
            assert_eq!(states.join("new_mv.bin").exists(), lost_later);
        }
    }

    #[test]
    fn populate_replace_works_without_hard_links() {
        let (live, crashed) = (TestDir::new("nolink_live"), TestDir::new("nolink_copy"));
        let db = db_with_old_view(&live.0);
        REFUSE_HARD_LINKS.with(|c| c.set(true));
        with_crash_copy(&live.0, &crashed.0, || db.query(NEW_VIEW).unwrap());
        let (from, to) = (live.0.join("from"), live.0.join("to"));
        fs::write(&from, b"content").unwrap();
        link_or_copy(&from, &to).unwrap();
        assert_eq!(fs::read(&to).unwrap(), b"content");
        assert!(link_or_copy(&from, &to).is_err(), "an existing file is never replaced");
        REFUSE_HARD_LINKS.with(|c| c.set(false));
        assert!(link_or_copy(&from, &to).is_err(), "an existing file is never replaced");
        // A folder can be opened but not read, so the copy fails after it began.
        let partial = live.0.join("partial");
        assert!(link_or_copy(&live.0, &partial).is_err());
        assert!(!partial.exists(), "a failed copy leaves nothing behind");
        assert_eq!(db.query(READ_NEW).unwrap().rows, new_rows());
        drop(db);

        let db = TrajectDb::open(DbConfig::new(&live.0)).unwrap();
        assert_eq!(db.query(READ_NEW).unwrap().rows, new_rows());
        // A later version still retracts the counted one, so the identity runs were copied too.
        let mut newer = crash_test_span(1, "m1", 5.0);
        newer.attributes.insert("_version".into(), JsonValue::Int(i64::MAX));
        db.ingest_spans(vec![newer]).unwrap();
        assert_eq!(
            db.query(READ_NEW).unwrap().rows,
            vec![vec![JsonValue::String("op".into()), JsonValue::Float(7.0)]]
        );
        let db = TrajectDb::open(DbConfig::new(&crashed.0)).unwrap();
        assert_eq!(db.query(READ_OLD).unwrap().rows, old_rows());
    }

    /// Make the next publication fail when it writes its catalog row: folders take the places of
    /// the next catalog records. `and_then` runs first.
    fn fail_next_commit(data_dir: &Path, and_then: impl FnOnce() + 'static) {
        let states = data_dir.join("mv_states");
        BEFORE_COMMIT_HOOK.with(|slot| {
            slot.replace(Some(Box::new(move || {
                and_then();
                let last = fs::read_dir(&states)
                    .unwrap()
                    .filter_map(|e| e.unwrap().file_name().into_string().ok())
                    .filter(|n| n.starts_with("views-") && n.ends_with(".ddl"))
                    .filter_map(|n| n.split('-').nth(1).and_then(|s| s.parse::<u64>().ok()))
                    .max()
                    .unwrap_or(0);
                let digest = crate::model::ids::Hash256(blake3::hash(b"m")).to_hex();
                for seq in last + 1..=last + 4 {
                    fs::create_dir(states.join(format!("views-{seq:020}-{digest}.ddl"))).unwrap();
                }
            })));
        });
    }

    fn unblock_commits(data_dir: &Path) {
        for name in files_starting_with(data_dir, "views-") {
            let path = data_dir.join("mv_states").join(name);
            if path.is_dir() {
                fs::remove_dir(path).unwrap();
            }
        }
    }

    #[test]
    fn failed_populate_replace_restores_the_old_view_and_leaves_no_folder() {
        let live = TestDir::new("failed");
        let db = db_with_old_view(&live.0);
        fail_next_commit(&live.0, || {});
        db.query(NEW_VIEW).unwrap_err();
        unblock_commits(&live.0);
        assert!(files_starting_with(&live.0, ".populate-").is_empty());
        assert_eq!(db.query(READ_OLD).unwrap().rows, old_rows());
        db.ingest_spans(vec![crash_test_span(3, "m1", 0.0)]).unwrap();
        drop(db);
        let db = TrajectDb::open(DbConfig::new(&live.0)).unwrap();
        assert_eq!(
            db.query(READ_OLD).unwrap().rows,
            vec![vec![JsonValue::String("m1".into()), JsonValue::Int(3)]]
        );
        db.query(NEW_VIEW).unwrap();
        assert_eq!(db.query(READ_NEW).unwrap().rows, new_rows());
    }

    /// When the old files cannot be put back at once, the folder with them must survive the
    /// process, so that the next open can do it.
    #[test]
    fn a_failed_restore_is_finished_by_the_next_open() {
        let live = TestDir::new("failed_restore");
        let db = db_with_old_view(&live.0);
        let (bin, aside) = (live.0.join("mv_states/m.bin"), live.0.join("mv_states/aside"));
        let (hook_bin, hook_aside) = (bin.clone(), aside.clone());
        // A folder with a file in it in the place of the state file makes the rename fail.
        fail_next_commit(&live.0, move || {
            fs::rename(&hook_bin, &hook_aside).unwrap();
            fs::create_dir(&hook_bin).unwrap();
            fs::write(hook_bin.join("file"), b"").unwrap();
        });
        db.query(NEW_VIEW).unwrap_err();
        unblock_commits(&live.0);
        assert_eq!(files_starting_with(&live.0, ".populate-").len(), 1);
        drop(db);
        fs::remove_file(bin.join("file")).unwrap();
        fs::remove_dir(&bin).unwrap();
        fs::rename(&aside, &bin).unwrap();
        for open in 1..=2 {
            let db = TrajectDb::open(DbConfig::new(&live.0)).unwrap();
            assert_eq!(db.query(READ_OLD).unwrap().rows, old_rows(), "open {open}");
            assert!(files_starting_with(&live.0, ".populate-").is_empty());
        }
    }

    fn populate_concurrently(source: &str) {
        let dir = std::env::temp_dir().join(format!("tra281-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE events (id Int64, kind String) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        let insert = |n: u8| {
            db.ingest_spans(vec![Span {
                trace_id: TraceId([n; 16]),
                span_id: SpanId([n; 8]),
                start_ns: 1,
                end_ns: 2,
                model: "m".into(),
                ..Default::default()
            }])
            .unwrap();
            db.query(&format!("INSERT INTO events VALUES ({n},'a')"))
                .unwrap();
            let score=json::parse(&format!(r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#)).unwrap();
            db.ingest_score_json_as_role(&[score], None).unwrap();
        };
        insert(1);
        insert(2);
        let field = match source {
            "events" => "kind",
            "spans" => "model",
            _ => "name",
        };
        let sql = format!(
            "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT {field}, countState() AS c FROM {source} GROUP BY {field}"
        );
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |used| {
                        paused.send(used).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(10));
                    })))
                });
                db.query(&sql)
            });
            let used = wait.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(used > 0);
            assert!(db.mv_catalog().get_mv("m").unwrap().is_none());
            scope.spawn(move || {
                insert(3);
                done.send(()).unwrap();
            });
            let completed = finished.recv_timeout(Duration::from_secs(2));
            release.send(()).unwrap();
            completed.unwrap();
            worker.join().unwrap().unwrap();
        });
        for sql in [
            "SELECT countMerge(c) FROM m_t",
            &format!("SELECT count() FROM {source}"),
        ] {
            assert_eq!(
                db.query(sql).unwrap().rows[0][0].as_u64(),
                Some(3),
                "{source}: {sql}"
            );
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra281_cancelled_population_keeps_prior_definition() {
        use crate::query::{executor::execute_statement_with_ctx, parser::parse_query};
        let dir =
            std::env::temp_dir().join(format!("tra281-cancel-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let ddl = "CREATE MATERIALIZED VIEW IF NOT EXISTS m TO m_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        db.ingest_spans(vec![Span {
            trace_id: TraceId([1; 16]),
            span_id: SpanId([1; 8]),
            model: "m".into(),
            start_ns: 1,
            end_ns: 2,
            ..Default::default()
        }])
        .unwrap();
        db.flush().unwrap();
        let cancel = |sql: &str| {
            let ctx = QueryExecutionContext::default();
            let signal = ctx.cancel.clone();
            FOLD_HOOK.with(|slot| {
                slot.replace(Some(Box::new(move |_| {
                    signal.store(true, AtomicOrdering::Release)
                })))
            });
            let error =
                execute_statement_with_ctx(&db, parse_query(sql).unwrap(), None, "test", &ctx)
                    .unwrap_err();
            assert!(error.to_string().contains("cancelled"), "{error}");
        };
        cancel(ddl);
        assert!(db.mv_catalog().get_mv("m").unwrap().is_none());
        db.query(ddl).unwrap();
        let replacement = ddl
            .replace(
                "CREATE MATERIALIZED VIEW IF NOT EXISTS",
                "CREATE OR REPLACE MATERIALIZED VIEW",
            )
            .replace("m_t", "new_target");
        cancel(&replacement);
        assert_eq!(
            db.mv_catalog().get_mv("m").unwrap().unwrap().target_table.as_deref(),
            Some("m_t")
        );
        assert_eq!(
            db.query("SELECT countMerge(c) FROM m_t").unwrap().rows[0][0].as_u64(),
            Some(1)
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra281_writes_during_backfill() {
        for source in ["events", "scores", "spans"] {
            populate_concurrently(source);
        }
    }

    /// A paused POPULATE must not hold the memtable flush gate: an ingest that
    /// crosses the flush threshold still flushes, and an erasure queued behind the
    /// POPULATE neither finishes early nor stops span ingest while it waits.
    fn populate_paused_under_flush_and_erasure(source: &str) {
        const HANG: Duration = Duration::from_secs(30);
        let dir =
            std::env::temp_dir().join(format!("tra281-gate-{}", SpanId::new_random().to_hex()));
        let mut cfg = DbConfig::new(&dir);
        cfg.span_memtable_flush_rows = 8;
        let db = TrajectDb::open(cfg).unwrap();
        let batch = |from: u8, to: u8| -> Vec<Span> {
            (from..to)
                .map(|n| Span {
                    trace_id: TraceId([n; 16]),
                    span_id: SpanId([n; 8]),
                    start_ns: 1,
                    end_ns: 2,
                    model: "m".into(),
                    ..Default::default()
                })
                .collect()
        };
        let segments = |db: &TrajectDb| db.inner.read().unwrap().columnar.segments.len();
        db.ingest_spans(batch(1, 5)).unwrap();
        db.flush().unwrap();
        db.ingest_spans(batch(5, 7)).unwrap();
        for n in 1..=3 {
            let score = json::parse(&format!(r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#)).unwrap();
            db.ingest_score_json_as_role(&[score], None).unwrap();
        }
        let field = if source == "spans" { "model" } else { "name" };
        let sql = format!(
            "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT {field}, countState() AS c FROM {source} GROUP BY {field}"
        );
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        let (entered, flushed, ingested, erased_early) = thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(HANG + HANG);
                    })))
                });
                db.query(&sql)
            });
            let entered = wait.recv_timeout(HANG);
            let before = segments(db);
            // Ten more spans cross the 8-row threshold, so this ingest runs the
            // inline auto-flush, which takes the memtable flush gate exclusively.
            let (done, finished) = mpsc::channel();
            scope.spawn(move || {
                db.ingest_spans(batch(7, 17)).unwrap();
                db.ingest_spans(batch(17, 19)).unwrap();
                done.send(segments(db)).unwrap();
            });
            let flushed = finished.recv_timeout(HANG).map(|after| after > before);
            // A span erasure waits for the POPULATE. Give it time to queue.
            let (purged, purge_done) = mpsc::channel();
            scope.spawn(move || {
                purged
                    .send(db.purge_trace_spans_only(&TraceId([1; 16])))
                    .unwrap();
            });
            thread::sleep(Duration::from_millis(200));
            let (done, finished) = mpsc::channel();
            scope.spawn(move || {
                db.ingest_spans(batch(19, 21)).unwrap();
                done.send(()).unwrap();
            });
            let ingested = finished.recv_timeout(HANG);
            let erased_early = purge_done.try_recv().is_ok();
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
            purge_done.recv_timeout(HANG).unwrap().unwrap();
            (entered, flushed, ingested, erased_early)
        });
        entered.unwrap();
        assert_eq!(flushed, Ok(true), "{source}: auto-flush must run while POPULATE is paused");
        assert_eq!(ingested, Ok(()), "{source}: span ingest must not queue behind the erasure");
        assert!(!erased_early, "{source}: erasure must wait for the POPULATE to publish");
        let expected = if source == "spans" { 19 } else { 3 };
        for sql in [
            "SELECT countMerge(c) FROM m_t".to_string(),
            format!("SELECT count() FROM {source}"),
        ] {
            assert_eq!(
                db.query(&sql).unwrap().rows[0][0].as_u64(),
                Some(expected),
                "{source}: {sql}"
            );
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra281_paused_populate_leaves_flush_gate_free() {
        for source in ["spans", "scores"] {
            populate_paused_under_flush_and_erasure(source);
        }
    }

    /// Writers outside ordinary ingest (the LWW tombstone phase and the rebalance score
    /// purge) must also wait for the publish. A delete applied after the catch-up queue is
    /// taken but before the view is registered is neither queued nor seen by the new view,
    /// which would keep the backfilled row counted.
    fn delete_during_publish(source: &str) {
        let dir =
            std::env::temp_dir().join(format!("tra281-publish-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for n in 1..=3u8 {
            db.ingest_spans(vec![Span {
                trace_id: TraceId([n; 16]),
                span_id: SpanId([n; 8]),
                start_ns: 1,
                end_ns: 2,
                model: "m".into(),
                ..Default::default()
            }])
            .unwrap();
            let score = json::parse(&format!(
                r#"{{"trace_id":"{}","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#,
                TraceId([n; 16]).to_hex()
            ))
            .unwrap();
            db.ingest_score_json_as_role(&[score], None).unwrap();
        }
        let tombstone = Span {
            trace_id: TraceId([1; 16]),
            span_id: SpanId([1; 8]),
            start_ns: 1,
            end_ns: 2,
            model: "m".into(),
            attributes: [
                ("_version".into(), JsonValue::Int(2)),
                ("is_deleted".into(), JsonValue::Bool(true)),
            ]
            .into(),
            ..Default::default()
        };
        let field = if source == "spans" { "model" } else { "name" };
        let sql = format!(
            "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT {field}, countState() AS c FROM {source} GROUP BY {field}"
        );
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                PUBLISH_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move || {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(&sql)
            });
            wait.recv_timeout(Duration::from_secs(30)).unwrap();
            let (done, finished) = mpsc::channel();
            scope.spawn(move || {
                let deleted = if source == "spans" {
                    db.ingest_spans_lww(vec![tombstone]).map(|_| ())
                } else {
                    db.purge_trace_scores_batch(&[TraceId([1; 16])]).map(|_| ())
                };
                done.send(deleted).unwrap();
            });
            // A delete that ignores the gate finishes inside the publish window.
            let early = finished.recv_timeout(Duration::from_millis(300));
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
            match early {
                Ok(deleted) => deleted.unwrap(),
                Err(_) => finished
                    .recv_timeout(Duration::from_secs(30))
                    .unwrap()
                    .unwrap(),
            }
        });
        for sql in [
            "SELECT countMerge(c) FROM m_t".to_string(),
            format!("SELECT count() FROM {source}"),
        ] {
            assert_eq!(
                db.query(&sql).unwrap().rows[0][0].as_u64(),
                Some(2),
                "{source}: {sql}"
            );
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra281_deletes_during_publish_reach_the_new_view() {
        for source in ["spans", "scores"] {
            delete_during_publish(source);
        }
    }

    /// A score DELETE that lands while a scores POPULATE folds its snapshot is queued and
    /// replayed at publish, so the backfilled score is retracted from the new view.
    #[test]
    fn tra281_score_delete_during_populate_is_retracted() {
        let dir =
            std::env::temp_dir().join(format!("tra281-sdel-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for n in 1..=3 {
            let score = json::parse(&format!(r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#)).unwrap();
            db.ingest_score_json_as_role(&[score], None).unwrap();
        }
        let key = db
            .inner
            .read()
            .unwrap()
            .eval_lsm
            .all_scores()
            .unwrap()
            .into_iter()
            .find(|s| s.score_id == "s1")
            .unwrap()
            .lsm_key();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT name, countState() AS c FROM scores GROUP BY name";
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let key = &key;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(sql)
            });
            wait.recv_timeout(Duration::from_secs(30)).unwrap();
            let (done, finished) = mpsc::channel();
            scope.spawn(move || done.send(db.delete_score(key)).unwrap());
            let deleted = finished.recv_timeout(Duration::from_secs(5));
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
            deleted.expect("the delete must not wait for the fold").unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM scores"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(2), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Acceptance 1 for a custom source: a writer whose store write has landed but whose
    /// MV feed has not run yet still holds the source gate, so the cut waits for it and
    /// the scan counts that row once. A row stored after the scan is queued and replayed
    /// at publish.
    #[test]
    fn tra281_cut_waits_for_a_writer_between_store_and_feed() {
        let dir =
            std::env::temp_dir().join(format!("tra281-feed-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE events (id Int64, kind String) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO events VALUES (1,'a')").unwrap();
        db.query("INSERT INTO events VALUES (2,'a')").unwrap();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT kind, countState() AS c FROM events GROUP BY kind";
        let (folded, fold_seen) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        let table = db.custom_tables().resolve_table_name("events").unwrap();
        thread::scope(|scope| {
            let db = &db;
            let gate = db
                .mv_catalog()
                .source_write(&MvSourceTable::Custom(table.clone()))
                .unwrap();
            let row: CustomRow = BTreeMap::from([
                ("id".to_string(), JsonValue::Int(3)),
                ("kind".to_string(), JsonValue::String("a".into())),
            ]);
            db.custom_tables().insert_rows(&table, vec![row.clone()]).unwrap();
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        folded.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(sql)
            });
            assert!(
                fold_seen.recv_timeout(Duration::from_millis(300)).is_err(),
                "the cut must wait for the writer that holds the gate"
            );
            db.mv_catalog().on_custom_rows_ingested(&table, &[row]).unwrap();
            drop(gate);
            fold_seen.recv_timeout(Duration::from_secs(30)).unwrap();
            db.query("INSERT INTO events VALUES (4,'a')").unwrap();
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM events"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(4), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A custom-source POPULATE pins the table under the cut and scans the pin after releasing
    /// it, so an insert into the source made while the scan runs finishes at once and is
    /// replayed at publish. Flushed segments and memtable rows are both in the pin.
    #[test]
    fn custom_source_insert_completes_while_the_backfill_scan_runs() {
        let dir =
            std::env::temp_dir().join(format!("populate-pin-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE events (id Int64, kind String) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO events VALUES (1,'a')").unwrap();
        db.custom_tables().flush_all().unwrap();
        db.query("INSERT INTO events VALUES (2,'a')").unwrap();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT kind, countState() AS c FROM events GROUP BY kind";
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                crate::storage::custom_tables::PINNED_SCAN_STARTED.with(|slot| {
                    slot.replace(Some(Box::new(move || {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(sql)
            });
            wait.recv_timeout(Duration::from_secs(30))
                .expect("the backfill must scan a pinned snapshot");
            let (done, finished) = mpsc::channel();
            scope.spawn(move || {
                done.send(db.query("INSERT INTO events VALUES (3,'a')").map(|_| ()))
                    .unwrap();
            });
            let inserted = finished.recv_timeout(Duration::from_secs(2));
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
            inserted
                .expect("the insert must not wait for the backfill scan")
                .unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM events"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(3), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Acceptance 1 for the scores source: a score writer whose store write has landed but
    /// whose MV feed has not run yet still holds the Scores gate, so the cut waits for it and
    /// the snapshot counts that score once. A score stored after the snapshot is queued and
    /// replayed at publish.
    #[test]
    fn tra281_scores_cut_waits_for_a_writer_between_store_and_feed() {
        let dir =
            std::env::temp_dir().join(format!("tra281-sfeed-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let score = |n: u8| {
            json::parse(&format!(r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#)).unwrap()
        };
        for n in 1..=2 {
            db.ingest_score_json_as_role(&[score(n)], None).unwrap();
        }
        // A third score, stored below the way a writer stores it, before its view feed.
        let mut held = db
            .inner
            .read()
            .unwrap()
            .eval_lsm
            .all_scores()
            .unwrap()
            .into_iter()
            .find(|s| s.score_id == "s1")
            .unwrap();
        held.score_id = "s3".into();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT name, countState() AS c FROM scores GROUP BY name";
        let (folded, fold_seen) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let gate = db.mv_catalog().source_write(&MvSourceTable::Scores).unwrap();
            db.inner.write().unwrap().eval_lsm.put_score(&held).unwrap();
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        folded.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(sql)
            });
            assert!(
                fold_seen.recv_timeout(Duration::from_millis(300)).is_err(),
                "the cut must wait for the score writer that holds the gate"
            );
            db.mv_catalog()
                .on_scores_ingested(std::slice::from_ref(&held))
                .unwrap();
            drop(gate);
            fold_seen.recv_timeout(Duration::from_secs(30)).unwrap();
            db.ingest_score_json_as_role(&[score(4)], None).unwrap();
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM scores"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(4), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A scores POPULATE paused in its fold holds the erasure gate (read). A user erasure
    /// queued behind it holds `s3_publish_lock`, and a rebalance score purge queues behind
    /// the erasure. The purge must not hold the Scores gate while it waits, or the POPULATE
    /// publish (which needs that gate exclusively) would wait for it until the deadline while
    /// the erasure waits for the POPULATE. All three must finish well inside the deadline.
    #[test]
    fn tra281_scores_populate_purge_and_erasure_do_not_wait_on_each_other() {
        let dir =
            std::env::temp_dir().join(format!("tra281-cycle-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for n in 1..=3u8 {
            let score = json::parse(&format!(
                r#"{{"trace_id":"{}","score_id":"s{n}","name":"grade","version_ns":1,"value":1}}"#,
                TraceId([n; 16]).to_hex()
            ))
            .unwrap();
            db.ingest_score_json_as_role(&[score], None).unwrap();
        }
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT name, countState() AS c FROM scores GROUP BY name";
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(30));
                    })))
                });
                db.query(sql)
            });
            wait.recv_timeout(Duration::from_secs(30)).unwrap();
            // The erasure takes `s3_publish_lock`, then waits for the erasure gate.
            let erasure = scope.spawn(move || db.delete_user_data("nobody"));
            thread::sleep(Duration::from_millis(200));
            // The purge queues behind the erasure.
            let purge = scope.spawn(move || db.purge_trace_scores_batch(&[TraceId([1; 16])]));
            thread::sleep(Duration::from_millis(200));
            let released = std::time::Instant::now();
            release.send(()).unwrap();
            let populated = worker.join().unwrap();
            let populate_took = released.elapsed();
            populated.expect("POPULATE must publish, not time out behind the purge");
            assert!(
                populate_took < Duration::from_secs(10),
                "POPULATE took {populate_took:?} to publish after it resumed"
            );
            erasure.join().unwrap().expect("user erasure");
            purge.join().unwrap().expect("score purge");
            assert!(
                released.elapsed() < Duration::from_secs(10),
                "erasure and purge took {:?} after the POPULATE resumed",
                released.elapsed()
            );
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM scores"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(2), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Acceptance 4: a span history that decodes well above a 16 MiB budget backfills
    /// with a non-zero reservation that stays inside the budget and is fully released.
    #[test]
    fn tra281_budgeted_span_backfill_stays_within_limit() {
        use crate::query::{executor::execute_statement_with_ctx, parser::parse_query};
        const BUDGET: usize = 16 * 1024 * 1024;
        let dir =
            std::env::temp_dir().join(format!("tra281-budget-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for start in (0..192u64).step_by(16) {
            let rows = (start + 1..=start + 16)
                .map(|id| Span {
                    trace_id: TraceId([7; 16]),
                    span_id: SpanId(id.to_be_bytes()),
                    start_ns: 1,
                    end_ns: 2,
                    model: "m".into(),
                    output_text: "x".repeat(128 * 1024),
                    ..Default::default()
                })
                .collect();
            db.ingest_spans(rows).unwrap();
            db.flush().unwrap();
        }
        let ctx = QueryExecutionContext::new(None, BUDGET, None);
        let (seen, observed) = mpsc::channel();
        FOLD_HOOK.with(|slot| {
            slot.replace(Some(Box::new(move |used| seen.send(used).unwrap())))
        });
        let ddl = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        execute_statement_with_ctx(&db, parse_query(ddl).unwrap(), None, "test", &ctx).unwrap();
        let used = observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(used > 0 && used <= BUDGET, "reserved {used} bytes during the backfill");
        assert_eq!(ctx.used_bytes.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(
            db.query("SELECT countMerge(c) FROM m_t").unwrap().rows[0][0].as_u64(),
            Some(192)
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Acceptance 4: a backfill of more than 65,536 identities spills the seen store at
    /// the threshold instead of buffering every record in memory.
    #[test]
    fn tra281_backfill_spills_seen_records_at_threshold() {
        let dir =
            std::env::temp_dir().join(format!("tra281-spill-{}", SpanId::new_random().to_hex()));
        let catalog = MaterializedViewCatalog::open(&dir).unwrap();
        let def = MaterializedViewDef::new(
            "big",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("model".into())],
            None,
            vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "*")],
        );
        let ctx = QueryExecutionContext::default();
        let total = SEEN_MEM_SPILL_THRESHOLD + 4_464;
        let mut build = catalog
            .begin_population_at_step(def, false, false, &ctx, None, None, true, None)
            .unwrap()
            .expect("a new view starts a population");
        drop(build.cut().unwrap());
        let mut peak = 0;
        for start in (0..total).step_by(1_000) {
            let chunk: Vec<Span> = (start..total.min(start + 1_000))
                .map(|i| Span {
                    trace_id: TraceId([9; 16]),
                    span_id: SpanId(((i + 1) as u64).to_be_bytes()),
                    model: "m".into(),
                    ..Default::default()
                })
                .collect();
            assert_eq!(build.spans(&chunk, true).unwrap(), chunk.len());
            peak = peak.max(build.mv.as_ref().unwrap().seen_store.mem_len());
        }
        assert!(peak <= SEEN_MEM_SPILL_THRESHOLD, "seen buffer peaked at {peak}");
        assert!(
            !build.mv.as_ref().unwrap().seen_store.runs.is_empty(),
            "the backfill must spill seen records into runs"
        );
        assert!(build.publish().unwrap());
        assert_eq!(
            catalog.query_mv_rows("big").unwrap()[0].values["c"].as_u64(),
            Some(total as u64)
        );
        drop(catalog);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Wait until a cut on `source` is registered as waiting.
    fn wait_for_waiting_cut(populations: &Populations, source: &MvSourceTable) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while populations
            .gates
            .lock()
            .unwrap()
            .get(source)
            .is_none_or(|c| c.waiting_cuts == 0)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the cut never started waiting"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Sixteen writers that overlap continuously, so the source always has a reader, must not
    /// keep a cut waiting: once the cut waits, new writers wait behind it.
    #[test]
    fn cut_is_not_starved_by_overlapping_writers() {
        let populations = Populations::default();
        let source = MvSourceTable::Spans;
        let stop = AtomicBool::new(false);
        let ctx = QueryExecutionContext::new(Some(5_000), 0, None);
        let (p, s, halt) = (&populations, &source, &stop);
        thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(move || {
                    while !halt.load(AtomicOrdering::Acquire) {
                        let read = p.acquire_read(s).unwrap();
                        thread::sleep(Duration::from_millis(5));
                        drop(read);
                    }
                });
            }
            thread::sleep(Duration::from_millis(100));
            let started = std::time::Instant::now();
            let cut = populations.acquire_write(&source, &ctx);
            let waited = started.elapsed();
            stop.store(true, AtomicOrdering::Release);
            drop(cut.expect("the cut must not time out behind overlapping writers"));
            assert!(
                waited < Duration::from_secs(1),
                "the cut waited {waited:?} behind overlapping writers"
            );
        });
        assert!(populations.gates.lock().unwrap().is_empty());
    }

    /// A thread that already holds a read on a source takes a second one without waiting for
    /// a waiting cut, which itself waits for the first read.
    #[test]
    fn nested_read_does_not_wait_for_a_waiting_cut() {
        let populations = Populations::default();
        let source = MvSourceTable::Scores;
        let ctx = QueryExecutionContext::new(Some(20_000), 0, None);
        let (p, s, c) = (&populations, &source, &ctx);
        let outer = populations.acquire_read(&source).unwrap();
        thread::scope(|scope| {
            let (done, cut_done) = mpsc::channel();
            scope.spawn(move || done.send(p.acquire_write(s, c).map(drop)).unwrap());
            wait_for_waiting_cut(p, s);
            let (inner_done, inner_seen) = mpsc::channel();
            scope.spawn(move || {
                // Another thread holds no read, so it waits for the cut.
                inner_done.send(p.acquire_read(s).map(drop)).unwrap();
            });
            let nested = populations.acquire_read(&source).unwrap();
            assert!(
                inner_seen.recv_timeout(Duration::from_millis(200)).is_err(),
                "a thread without a read must wait for the waiting cut"
            );
            drop(nested);
            drop(outer);
            cut_done
                .recv_timeout(Duration::from_secs(10))
                .unwrap()
                .expect("the cut goes ahead once both reads are released");
            inner_seen.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        });
        assert!(populations.gates.lock().unwrap().is_empty());
    }

    /// A cut that gives up at its deadline wakes the writers it held back.
    #[test]
    fn cut_timeout_releases_waiting_writers() {
        let populations = Populations::default();
        let source = MvSourceTable::Spans;
        let ctx = QueryExecutionContext::new(Some(2_000), 0, None);
        let (p, s, c) = (&populations, &source, &ctx);
        let held = populations.acquire_read(&source).unwrap();
        thread::scope(|scope| {
            let (done, cut_done) = mpsc::channel();
            scope.spawn(move || done.send(p.acquire_write(s, c).map(drop)).unwrap());
            wait_for_waiting_cut(p, s);
            let (read_done, read_seen) = mpsc::channel();
            scope.spawn(move || read_done.send(p.acquire_read(s).map(drop)).unwrap());
            let timed_out = cut_done.recv_timeout(Duration::from_secs(10)).unwrap();
            assert!(timed_out.is_err(), "the cut must give up at its deadline");
            read_seen
                .recv_timeout(Duration::from_secs(10))
                .expect("the held-back writer must be woken")
                .unwrap();
        });
        drop(held);
        assert!(populations.gates.lock().unwrap().is_empty());
    }

    /// Every writer takes the source gate before the memtable flush gate. A span ingest held
    /// back by a waiting POPULATE cut therefore holds no flush gate, so a writer that holds
    /// the source gate and then needs the flush gate exclusively (as the LWW tombstone phase
    /// does) gets it, and the cut, the ingest and that writer all finish.
    #[test]
    fn ingest_held_back_by_a_cut_does_not_hold_the_flush_gate() {
        use crate::query::{executor::execute_statement_with_ctx, parser::parse_query};
        let dir =
            std::env::temp_dir().join(format!("populate-order-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let span = |n: u8| Span {
            trace_id: TraceId([n; 16]),
            span_id: SpanId([n; 8]),
            start_ns: 1,
            end_ns: 2,
            model: "m".into(),
            ..Default::default()
        };
        db.ingest_spans(vec![span(1), span(2)]).unwrap();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        let ctx = QueryExecutionContext::new(Some(30_000), 0, None);
        thread::scope(|scope| {
            let db = &db;
            let ctx = &ctx;
            // Stands in for the LWW tombstone phase, which takes the source gate first.
            let held = db.mv_catalog().source_write(&MvSourceTable::Spans).unwrap();
            let populate = scope.spawn(move || {
                execute_statement_with_ctx(db, parse_query(sql).unwrap(), None, "test", ctx)
                    .map(drop)
            });
            wait_for_waiting_cut(&db.mv_catalog().populations, &MvSourceTable::Spans);
            let (ingested, ingest_done) = mpsc::channel();
            scope.spawn(move || ingested.send(db.ingest_spans(vec![span(3)]).map(drop)).unwrap());
            assert!(
                ingest_done.recv_timeout(Duration::from_millis(200)).is_err(),
                "a new writer must wait for the waiting cut"
            );
            let (locked, lock_done) = mpsc::channel();
            scope.spawn(move || {
                locked
                    .send(db.quiesce_bg_flush_and_lock_write().map(drop))
                    .unwrap()
            });
            let exclusive = lock_done.recv_timeout(Duration::from_secs(5));
            drop(held);
            exclusive
                .expect("the flush gate must be free while the ingest waits for the cut")
                .unwrap();
            populate.join().unwrap().unwrap();
            ingest_done.recv_timeout(Duration::from_secs(30)).unwrap().unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM spans"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(3), "{sql}");
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Stateless span ingest does not read the erasure gate. A POPULATE paused in its backfill
    /// holds that gate and a user erasure queues behind it there; ingest still finishes at
    /// once, the erasure still waits for the POPULATE, and the view counts every span once.
    #[test]
    fn stateless_ingest_is_not_held_back_by_an_erasure_queued_behind_populate() {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use crate::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
        const HANG: Duration = Duration::from_secs(30);
        let dir = std::env::temp_dir().join(format!(
            "populate-stateless-{}",
            SpanId::new_random().to_hex()
        ));
        let mut cfg = DbConfig::new(&dir);
        let mut s3 = StatelessS3Config::new("populate", &dir);
        s3.durability = StatelessDurability::Sync;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        cfg.stateless_s3 = Some((store, s3));
        let db = TrajectDb::open(cfg).unwrap();
        let span = |n: u8| Span {
            trace_id: TraceId([n; 16]),
            span_id: SpanId([n; 8]),
            start_ns: 1,
            end_ns: 2,
            model: "m".into(),
            ..Default::default()
        };
        db.ingest_spans(vec![span(1), span(2)]).unwrap();
        let sql = "CREATE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(HANG);
                    })))
                });
                db.query(sql).map(drop)
            });
            wait.recv_timeout(HANG).unwrap();
            let (erased, erase_done) = mpsc::channel();
            scope.spawn(move || erased.send(db.delete_user_data("nobody").map(drop)).unwrap());
            // Give the erasure time to queue on the erasure gate.
            thread::sleep(Duration::from_millis(200));
            let (ingested, ingest_done) = mpsc::channel();
            scope.spawn(move || ingested.send(db.ingest_spans(vec![span(3)]).map(drop)).unwrap());
            let ingest = ingest_done.recv_timeout(Duration::from_secs(2));
            let erased_early = erase_done.try_recv().is_ok();
            release.send(()).unwrap();
            worker.join().unwrap().unwrap();
            assert!(!erased_early, "the erasure must wait for the POPULATE to publish");
            erase_done.recv_timeout(HANG).unwrap().unwrap();
            ingest
                .expect("stateless ingest must not wait for the queued erasure")
                .unwrap();
        });
        for sql in ["SELECT countMerge(c) FROM m_t", "SELECT count() FROM spans"] {
            assert_eq!(db.query(sql).unwrap().rows[0][0].as_u64(), Some(3), "{sql}");
        }
        drop(db);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_populate_or_replace_waiting_on_serial_lock_enforces_owner_check() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_mv_populate_replace_owner_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        db.query("CREATE ROLE role_a").unwrap();
        db.query("CREATE ROLE role_b").unwrap();
        for role in ["role_a", "role_b"] {
            db.query(&format!("GRANT SELECT, INSERT, DELETE ON * TO {role}"))
                .unwrap();
        }
        db.ingest_spans(vec![Span {
            trace_id: TraceId([0x31; 16]),
            span_id: SpanId([0x32; 8]),
            model: "gpt-4o".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_100_000_000,
            ..Default::default()
        }])
        .unwrap();
        db.flush().unwrap();

        let sql_a = "CREATE MATERIALIZED VIEW m TO a_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        let sql_b = "CREATE OR REPLACE MATERIALIZED VIEW m TO b_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";

        let (paused_tx, paused_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (b_at_lock_tx, b_at_lock_rx) = mpsc::channel::<()>();
        let (b_done_tx, b_done_rx) = mpsc::channel::<()>();
        let a_released = AtomicBool::new(false);
        let b_reached_serial_lock = Arc::new(AtomicBool::new(false));

        let (b_res, b_saw_a_released) = thread::scope(|scope| {
            let db_ref = &db;
            let a_released_ref = &a_released;
            let b_reached_for_hook = Arc::clone(&b_reached_serial_lock);

            let worker_a = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused_tx.send(()).unwrap();
                        let _ = release_rx.recv_timeout(Duration::from_secs(10));
                    })))
                });
                db_ref.query_as_role(sql_a, Some("role_a"))
            });

            paused_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(db_ref.mv_catalog().get_mv("m").unwrap().is_none());

            let worker_b = scope.spawn(move || {
                BEFORE_SERIAL_LOCK_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |catalog: &MaterializedViewCatalog| {
                        assert!(
                            catalog.get_mv("m").unwrap().is_none(),
                            "view must not exist yet when role_b enters begin_population_at_step"
                        );
                        assert!(
                            catalog.populations.serial.try_lock().is_err(),
                            "role_a must still hold populations.serial when role_b arrives"
                        );
                        b_reached_for_hook.store(true, AtomicOrdering::Release);
                        b_at_lock_tx.send(()).unwrap();
                    })))
                });
                let res = db_ref.query_as_role(sql_b, Some("role_b"));
                let saw_release = a_released_ref.load(AtomicOrdering::Acquire);
                let _ = b_done_tx.send(());
                (res, saw_release)
            });

            b_at_lock_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(
                b_done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
                "role_b must remain blocked on populations.serial while role_a holds it"
            );

            a_released.store(true, AtomicOrdering::Release);
            release_tx.send(()).unwrap();
            worker_a.join().unwrap().unwrap();
            worker_b.join().unwrap()
        });

        assert!(
            b_reached_serial_lock.load(AtomicOrdering::Acquire),
            "role_b must have entered begin_population_at_step before role_a published"
        );
        assert!(
            b_saw_a_released,
            "role_b must have waited until role_a released populations.serial"
        );
        assert!(
            matches!(b_res, Err(DbError::PermissionDenied(_))),
            "role_b's CREATE OR REPLACE POPULATE waiting on serial lock must be denied, got {b_res:?}"
        );
        let def = db
            .mv_catalog()
            .get_mv("m")
            .unwrap()
            .expect("role_a's view must remain intact");
        assert_eq!(def.owner_role.as_deref(), Some("role_a"));
        assert_eq!(def.target_table.as_deref(), Some("a_t"));

        let b_after = db.query_as_role(sql_b, Some("role_b"));
        assert!(matches!(b_after, Err(DbError::PermissionDenied(_))));
        let a_replace = db.query_as_role(
            "CREATE OR REPLACE MATERIALIZED VIEW m TO a_t2 POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model",
            Some("role_a"),
        );
        assert!(
            a_replace.is_ok(),
            "owner role_a must be allowed to replace: {a_replace:?}"
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_value_array_join_newer_version_during_populate_counts_once() {
        let dir = std::env::temp_dir().join(format!(
            "mv-aj1-pop-hook-{}",
            SpanId::new_random().to_hex()
        ));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let make_span = |ver: i64, cost: f64| {
            let mut sp = Span {
                trace_id: TraceId([7; 16]),
                span_id: SpanId([7; 8]),
                model: "gpt-4o".into(),
                start_ns: 1,
                end_ns: 2,
                cost_usd: cost,
                ..Default::default()
            };
            sp.attributes.insert("_version".into(), JsonValue::Int(ver));
            sp
        };
        db.ingest_spans(vec![make_span(1, 1.0)]).unwrap();
        db.flush().unwrap();

        let sql = "CREATE MATERIALIZED VIEW one TO one_t POPULATE AS SELECT k, countState() AS c FROM spans ARRAY JOIN ['x'] AS k GROUP BY k";
        let (paused, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel::<()>();
        let (done, finished) = mpsc::channel();
        thread::scope(|scope| {
            let db = &db;
            let worker = scope.spawn(move || {
                FOLD_HOOK.with(|slot| {
                    slot.replace(Some(Box::new(move |_| {
                        paused.send(()).unwrap();
                        let _ = resume.recv_timeout(Duration::from_secs(10));
                    })))
                });
                db.query(sql)
            });
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(db.mv_catalog().get_mv("one").unwrap().is_none());
            scope.spawn(move || {
                db.ingest_spans(vec![make_span(2, 2.0)]).unwrap();
                done.send(()).unwrap();
            });
            let completed = finished.recv_timeout(Duration::from_secs(5));
            release.send(()).unwrap();
            completed.unwrap();
            worker.join().unwrap().unwrap();
        });

        let rows = db
            .query("SELECT k, countMerge(c) FROM one_t GROUP BY k ORDER BY k")
            .unwrap()
            .rows;
        assert_eq!(
            rows,
            vec![vec![JsonValue::String("x".into()), JsonValue::Int(1)]],
            "newer version arriving during POPULATE must retract v1 rather than double-count"
        );
        assert_eq!(
            db.query("SELECT count() FROM spans").unwrap().rows[0][0].as_u64(),
            Some(1)
        );
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }
}
