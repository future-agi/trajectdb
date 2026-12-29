//! Local ownership committed with the applied watermark. All writers hold apply_lock.
use super::*;

mod repair;
pub(super) use repair::{SidecarRepair, seal_copies};

const PENDING: &str = "ownership_pending.state";
const TRACES: &str = "owned_traces.state";
const TOMBS: &str = "tombstone_traces.state";
const KEYS: &str = "owned_keys.state";

// Some writes are idempotent on retry (for example an already-created catalog object).
// Their second execution need not touch any keys. Keep the original local effects indexed
// by successful entry so a shorter replay can publish just its own prefix.
#[derive(Clone, Default)]
pub(super) struct Effects {
    added: HashSet<TraceId>,
    removed: Option<TraceId>,
    keys: HashSet<String>,
}

pub(super) type History = BTreeMap<u64, Effects>;

#[derive(Default)]
pub(super) struct Changes {
    history: History,
    restoring_keys: bool,
    membership: HashMap<TraceId, bool>,
    tombstones: HashSet<TraceId>,
    keys: HashSet<String>,
}

impl Changes {
    pub(super) fn record(
        &mut self,
        index: u64,
        added: Vec<TraceId>,
        removed: Option<TraceId>,
        keys: Vec<String>,
    ) {
        if added.is_empty()
            && removed.is_none()
            && keys.is_empty()
            && !self.history.contains_key(&index)
        {
            return;
        }
        let effects = self.history.entry(index).or_default();
        self.restoring_keys |= !effects.keys.is_empty();
        effects.added.extend(added);
        effects.removed = effects.removed.or(removed);
        effects.keys.extend(keys);
        for &tid in &effects.added {
            self.membership.insert(tid, true);
            self.tombstones.insert(tid);
        }
        if let Some(tid) = effects.removed {
            self.membership.insert(tid, false);
        }
        self.keys.extend(effects.keys.iter().cloned());
    }

    pub(super) fn stage(mut self, rt: &ShardRaftRuntime, encrypted: bool) -> Staged {
        self.membership
            .retain(|id, present| rt.owned_traces.contains(id) != *present);
        self.tombstones
            .retain(|id| !rt.tombstone_traces.contains(id));
        self.keys.retain(|key| !rt.owned_keys.contains(key));
        let mut staged = Staged {
            history: self.history,
            ..Staged::default()
        };
        if self.restoring_keys && !self.keys.is_empty() {
            let mut keys = rt.owned_keys.clone();
            keys.extend(self.keys.iter().cloned());
            staged.restore_keys = Some(keys);
        }
        for (tid, present) in self.membership {
            if present {
                staged.add.push(tid);
            } else {
                staged.remove.push(tid);
            }
        }
        staged.tombs.extend(self.tombstones);
        staged.keys.extend(self.keys);
        if encrypted {
            if !staged.add.is_empty() || !staged.remove.is_empty() {
                let mut full = rt.owned_traces.clone();
                staged.update_membership(&mut full);
                staged.sealed_traces = Some(full);
            }
            if !staged.tombs.is_empty() {
                let mut full = rt.tombstone_traces.clone();
                full.extend(&staged.tombs);
                staged.sealed_tombs = Some(full);
            }
        }
        staged
    }
}

#[derive(Default)]
pub(super) struct Staged {
    history: History,
    restore_keys: Option<HashSet<String>>,
    add: Vec<TraceId>,
    remove: Vec<TraceId>,
    tombs: Vec<TraceId>,
    keys: Vec<String>,
    sealed_traces: Option<HashSet<TraceId>>,
    sealed_tombs: Option<HashSet<TraceId>>,
}

impl Staged {
    pub(super) fn has_changes(&self) -> bool {
        !(self.add.is_empty()
            && self.remove.is_empty()
            && self.tombs.is_empty()
            && self.keys.is_empty())
    }
    fn update_membership(&self, owned: &mut HashSet<TraceId>) {
        owned.extend(&self.add);
        for tid in &self.remove {
            owned.remove(tid);
        }
    }

    /// Publish the ownership of a pass whose watermark `index` is durable.
    pub(super) fn publish(mut self, rt: &mut ShardRaftRuntime, index: u64) {
        self.update_membership(&mut rt.owned_traces);
        rt.tombstone_traces.extend(self.tombs);
        rt.owned_keys.extend(self.keys);
        rt.ownership_unpublished = self.history.split_off(&index.saturating_add(1));
    }

    /// Keep the effects of a pass that stopped before its watermark was durable. Its rows are
    /// stored, but a second run of the same entries may report nothing.
    pub(super) fn keep(self, rt: &mut ShardRaftRuntime, pending_through: u64) {
        rt.ownership_pending_through = pending_through;
        rt.ownership_unpublished = self.history;
    }

    pub(super) fn persist(
        &mut self,
        group: &ShardRaftGroup,
        index: u64,
        pending_through: u64,
    ) -> Result<()> {
        let dir = &group.persist_dir;
        let shard = group.shard_id;
        let kr = group.key_ring.as_ref();
        let traces_changed = !self.add.is_empty() || !self.remove.is_empty();
        if !traces_changed && self.tombs.is_empty() && self.keys.is_empty() {
            return Ok(());
        }

        // The log remains intact for replay. Save only the append offsets and previous
        // sealed envelopes that a rename could replace, together with entry-local effects.
        let mut undo = Undo::new(index, index.max(pending_through));
        if !self.tombs.is_empty() {
            undo.capture(dir, TOMBS, self.sealed_tombs.is_some())?;
        }
        if traces_changed {
            undo.capture(dir, TRACES, self.sealed_traces.is_some())?;
        }
        if !self.keys.is_empty() {
            undo.capture(dir, KEYS, kr.is_some_and(|k| k.has_master_key()))?;
        }
        undo.history = std::mem::take(&mut self.history);
        let saved = undo.save(dir, shard, kr);
        self.history = undo.history;
        saved?;
        if let Some(keys) = &self.restore_keys {
            group.db.replace_raft_shard_keys(shard, keys)?;
        }

        // Record historical scope before an owned trace can disappear, even when the
        // same successful prefix both creates and removes the trace.
        if let Some(full) = &self.sealed_tombs {
            persist_owned_traces(&dir.join(TOMBS), shard, full, kr)?;
        } else {
            append_owned_traces_delta(&dir.join(TOMBS), &self.tombs, &[])?;
        }
        #[cfg(test)]
        fail_step(1)?;
        if let Some(full) = &self.sealed_traces {
            persist_owned_traces(&dir.join(TRACES), shard, full, kr)?;
        } else {
            append_owned_traces_delta(&dir.join(TRACES), &self.add, &self.remove)?;
        }
        #[cfg(test)]
        fail_step(2)?;
        append_owned_keys_delta(&dir.join(KEYS), shard, &self.keys, kr)
    }
}

/// Restore the previous watermark's ownership if a prefix stopped between sidecar
/// writes. The retained outcomes fence compaction while the Raft log is replayed.
/// Every recovery step is idempotent, including a second crash during recovery.
struct Undo {
    index: u64,
    through: u64,
    files: Vec<(String, Previous)>,
    history: History,
}

enum Previous {
    Missing,
    Append(u64),
    Sealed(Vec<u8>),
}

impl Undo {
    fn new(index: u64, through: u64) -> Self {
        Self {
            index,
            through,
            files: Vec::new(),
            history: History::new(),
        }
    }

    fn capture(&mut self, dir: &Path, name: &str, encrypted: bool) -> Result<()> {
        let previous = match fs::File::open(dir.join(name)) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Previous::Missing,
            Err(err) => return Err(err.into()),
            Ok(mut file) => {
                let meta = file.metadata()?;
                if !meta.is_file() {
                    return Err(DbError::Storage(format!(
                        "invalid ownership sidecar {name}"
                    )));
                }
                let mut prefix = [0; 4];
                if !encrypted
                    || (name == KEYS
                        && file.read(&mut prefix)? == 4
                        && &prefix == OWNED_KEYS_ENC_FRAME_MAGIC)
                {
                    Previous::Append(meta.len())
                } else {
                    // Includes the one-time conversion of a legacy sealed key file to OKD1.
                    let raw = fs::read(dir.join(name))?;
                    if !raw.is_empty() && !is_aead_envelope(&raw) {
                        return Err(corrupt());
                    }
                    Previous::Sealed(raw)
                }
            }
        };
        self.files.push((name.to_owned(), previous));
        Ok(())
    }

    fn save(&self, dir: &Path, shard: u32, kr: Option<&KeyRing>) -> Result<()> {
        #[cfg(test)]
        fail_step(4)?;
        let mut text = format!("OW1 {shard} {} {}\n", self.index, self.through);
        for (name, file) in &self.files {
            text.push_str(name);
            text.push(' ');
            match file {
                Previous::Missing => text.push('-'),
                Previous::Append(len) => text.push_str(&len.to_string()),
                Previous::Sealed(data) => {
                    text.push('=');
                    text.push_str(&base64_encode(data));
                }
            }
            text.push('\n');
        }
        for (index, effects) in &self.history {
            for id in &effects.added {
                text.push_str(&format!("@{index} +{}\n", id.to_hex()));
            }
            if let Some(id) = effects.removed {
                text.push_str(&format!("@{index} -{}\n", id.to_hex()));
            }
            for value in &effects.keys {
                let json = JsonValue::String(value.clone()).to_canonical_string();
                text.push_str(&format!("@{index} k{json}\n"));
            }
        }
        let mut bytes = text.into_bytes();
        let crc = crate::crypto::crc32c::crc32c(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        if let Some(key) = kr.filter(|k| k.has_master_key()) {
            let sealed = key.encrypt(format!("raft:ownership_undo:{shard}").as_bytes(), &bytes);
            crate::crypto::aead::zeroize_bytes(&mut bytes);
            bytes = sealed?;
        }
        atomic_write_file(&dir.join(PENDING), &bytes)
    }

    fn load(dir: &Path, shard: u32, kr: Option<&KeyRing>) -> Result<Option<Self>> {
        let mut bytes = match fs::read(dir.join(PENDING)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(data) => data,
        };
        if is_aead_envelope(&bytes) {
            let key = kr.ok_or_else(corrupt)?;
            bytes = key.decrypt(format!("raft:ownership_undo:{shard}").as_bytes(), &bytes)?;
        } else if kr.is_some_and(|k| k.has_master_key())
            && !dir.join(RAFT_TDE_MIGRATING_MARKER_FILE).exists()
        {
            return Err(corrupt());
        }
        let len = bytes.len().checked_sub(4).ok_or_else(corrupt)?;
        if crate::crypto::crc32c::crc32c(&bytes[..len]).to_le_bytes() != bytes[len..] {
            return Err(corrupt());
        }
        let mut lines = std::str::from_utf8(&bytes[..len])
            .map_err(|_| corrupt())?
            .lines();
        let prefix = format!("OW1 {shard} ");
        let header = lines
            .next()
            .and_then(|h| h.strip_prefix(&prefix))
            .ok_or_else(corrupt)?;
        let (index, through) = header.split_once(' ').ok_or_else(corrupt)?;
        let mut undo = Self::new(
            index.parse().map_err(|_| corrupt())?,
            through.parse().map_err(|_| corrupt())?,
        );
        if undo.index > undo.through || undo.through == 0 {
            return Err(corrupt());
        }
        for line in lines {
            let (name, value) = line.split_once(' ').ok_or_else(corrupt)?;
            if let Some(index) = name.strip_prefix('@') {
                let index: u64 = index.parse().map_err(|_| corrupt())?;
                if index == 0 || index > undo.through {
                    return Err(corrupt());
                }
                let effects = undo.history.entry(index).or_default();
                if let Some(json) = value.strip_prefix('k') {
                    let parsed = json::parse(json)?;
                    effects
                        .keys
                        .insert(parsed.as_str().ok_or_else(corrupt)?.to_owned());
                } else {
                    let hex = value.strip_prefix(['+', '-']).ok_or_else(corrupt)?;
                    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(corrupt());
                    }
                    let tid = TraceId::from_hex(hex)?;
                    if value.starts_with('+') {
                        effects.added.insert(tid);
                    } else if effects.removed.replace(tid).is_some() {
                        return Err(corrupt());
                    }
                }
                continue;
            }
            if !matches!(name, TOMBS | TRACES | KEYS) || undo.files.iter().any(|(n, _)| n == name) {
                return Err(corrupt());
            }
            let previous = if value == "-" {
                Previous::Missing
            } else if let Some(encoded) = value.strip_prefix('=') {
                let data = base64_decode(encoded)?;
                if !data.is_empty() && !is_aead_envelope(&data) {
                    return Err(corrupt());
                }
                Previous::Sealed(data)
            } else {
                Previous::Append(value.parse().map_err(|_| corrupt())?)
            };
            undo.files.push((name.to_owned(), previous));
        }
        Ok(Some(undo))
    }
}

fn corrupt() -> DbError {
    DbError::Corruption("invalid ownership recovery journal".into())
}

pub(super) fn recover(dir: &Path, shard: u32, kr: Option<&KeyRing>, applied: u64) -> Result<u64> {
    let installing = dir.join(INSTALL_PENDING_STATE_FILE).try_exists()?;
    let loaded = match Undo::load(dir, shard, kr) {
        // The install repairs the shard without a plaintext journal, so damage must not stop it.
        Err(DbError::Corruption(_)) if installing && kr.is_none_or(|key| !key.has_master_key()) => {
            let raw = fs::read(dir.join(PENDING))?;
            if is_aead_envelope(&raw) {
                return Err(corrupt());
            }
            repair::set_aside(dir, shard, PENDING, &raw, None)?;
            clear(dir)?;
            None
        }
        loaded => loaded?,
    };
    let Some(mut undo) = loaded else {
        return Ok(0);
    };
    if applied >= undo.through {
        clear(dir)?;
        return Ok(0);
    }
    // An unfinished snapshot install rewrites the sidecars itself. It still needs the effects in
    // this journal, because rows of those entries can be stored here.
    if !installing && applied < undo.index {
        for (name, file) in std::mem::take(&mut undo.files) {
            let path = dir.join(name);
            match file {
                Previous::Missing => match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err.into()),
                },
                Previous::Append(len) => {
                    let f = OpenOptions::new().write(true).open(path)?;
                    if f.metadata()?.len() < len {
                        return Err(corrupt());
                    }
                    f.set_len(len)?;
                    f.sync_data()?;
                }
                Previous::Sealed(raw) => atomic_write_file(&path, &raw)?,
            }
        }
        crate::storage::kernel_io::sync_dir(dir)?;
    }
    undo.files.clear();
    undo.index = 0;
    undo.history.retain(|index, _| *index > applied);
    undo.save(dir, shard, kr)?;
    Ok(undo.through)
}

pub(super) fn keep_boundary(
    dir: &Path,
    shard: u32,
    kr: Option<&KeyRing>,
    through: u64,
) -> Result<()> {
    let undo = Undo::load(dir, shard, kr)?.ok_or_else(corrupt)?;
    if undo.through != through || !undo.files.is_empty() {
        return Err(corrupt());
    }
    undo.save(dir, shard, kr)
}

/// Entry effects that the journal still holds. Call it after [`recover`].
pub(super) fn journal_effects(dir: &Path, shard: u32, kr: Option<&KeyRing>) -> Result<History> {
    Ok(Undo::load(dir, shard, kr)?
        .map(|undo| undo.history)
        .unwrap_or_default())
}

/// Start a pass over entries that an earlier pass already ran. The runtime holds every effect
/// that is not published, also when the journal itself could not be written.
pub(super) fn retry(group: &ShardRaftGroup) -> Result<Changes> {
    let dir = &group.persist_dir;
    let applied = load_applied_index(&dir.join("applied_index.state"))?;
    recover(dir, group.shard_id, group.key_ring.as_ref(), applied)?;
    let rt = group
        .runtime
        .lock()
        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
    Ok(Changes {
        history: rt.ownership_unpublished.clone(),
        ..Changes::default()
    })
}

/// The caller has written a watermark that covers the journal.
pub(super) fn clear(dir: &Path) -> Result<()> {
    match fs::remove_file(dir.join(PENDING)) {
        Ok(()) => crate::storage::kernel_io::sync_dir(dir).map_err(Into::into),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

pub(super) fn check_compaction(rt: &ShardRaftRuntime) -> Result<()> {
    if rt.metadata_error_at.is_some() || rt.ownership_pending_through > rt.persisted_applied_index {
        return Err(DbError::Storage(
            "snapshot compaction requires durable applied ownership".into(),
        ));
    }
    Ok(())
}

/// Traces that an entry adds, read from its command without running it.
fn added_traces(cmd: &MultiRaftCmd) -> Result<Vec<TraceId>> {
    Ok(match cmd {
        MultiRaftCmd::IngestSpanBatch { spans_json, .. } => {
            let spans = MultiRaftCmd::parse_spans_json(spans_json)?;
            spans.iter().map(|span| span.trace_id).collect()
        }
        MultiRaftCmd::IngestScoreBatch { scores_json, .. } => {
            let scores = MultiRaftCmd::parse_scores_lww_json(scores_json)?;
            scores.iter().map(|(score, _)| score.trace_id).collect()
        }
        MultiRaftCmd::ApplyLocalHttpWrite { path, body_b64, .. } => {
            extract_trace_ids_from_local_http_write(path, &base64_decode(body_b64)?, &[])
        }
        _ => Vec::new(),
    })
}

/// Rows of unpublished entries can be stored here. Count those of entries that the snapshot
/// covers as this shard's own, so that the install removes the ones the leader no longer has.
/// Later entries run again after the install, so [`carry_over`] keeps their ownership instead.
///
/// Call it once the install is durably pending and before it changes the store. The claim is
/// durable on return: the Raft snapshot replaces the log and outdates the journal, and after a
/// stop behind that point nothing else names these rows.
pub(super) fn claim_unpublished(
    group: &ShardRaftGroup,
    rt: &mut ShardRaftRuntime,
    snapshot_index: u64,
) -> Result<()> {
    let mut traces = HashSet::new();
    let mut keys = HashSet::new();
    for (_, effects) in rt.ownership_unpublished.range(..=snapshot_index) {
        traces.extend(&effects.added);
        keys.extend(effects.keys.iter().cloned());
    }
    let shared = group.db.is_shared_raft_store()?;
    // A pass that stopped before it wrote the journal left only its log entries. In a shared
    // store a trace known from the log alone could belong to another shard.
    if !shared {
        let applied = rt.persisted_applied_index;
        let ran = rt.apply_results.attempted_through().min(snapshot_index);
        let mut logged = HashSet::new();
        for entry in rt.node.log.iter().filter(|e| e.index > applied && e.index <= ran) {
            // An entry that cannot be decoded stopped apply before it stored anything.
            if let Ok((cmd, _)) = MultiRaftCmd::decode_log_entry(&entry.command) {
                logged.extend(added_traces(&cmd).unwrap_or_default());
            }
        }
        logged.retain(|id| !traces.contains(id) && !rt.owned_traces.contains(id));
        traces.extend(with_local_rows(&group.db, logged)?);
    }
    if !traces.is_subset(&rt.owned_traces) {
        let mut owned = rt.owned_traces.clone();
        owned.extend(&traces);
        let path = group.persist_dir.join(TRACES);
        persist_owned_traces(&path, group.shard_id, &owned, group.key_ring.as_ref())?;
        rt.owned_traces = owned;
    }
    // A reopened shard adds its owned traces to this set.
    rt.tombstone_traces.extend(traces);
    if shared && !rt.ownership_unpublished.is_empty() {
        if !keys.is_subset(&rt.owned_keys) {
            let mut owned = rt.owned_keys.clone();
            owned.extend(keys);
            let path = group.persist_dir.join(KEYS);
            persist_owned_keys(&path, group.shard_id, &owned, group.key_ring.as_ref())?;
            rt.owned_keys = owned;
        }
        // Until the install is complete, a purge must not reach keys of later entries.
        group.db.replace_raft_shard_keys(group.shard_id, &rt.owned_keys)?;
    }
    Ok(())
}

/// The traces that have a span or a score here. After a restart every entry above the watermark
/// counts as possibly run, and a purge for one that never ran costs an index rebuild, or refuses
/// the install while cold segments are detached.
fn with_local_rows(db: &TrajectDb, mut traces: HashSet<TraceId>) -> Result<HashSet<TraceId>> {
    if traces.is_empty() {
        return Ok(traces);
    }
    let with_spans = db.local_span_trace_ids()?;
    let mut without_rows = Vec::new();
    for id in &traces {
        if !with_spans.contains(id) && db.export_scores_for_trace(id)?.is_empty() {
            without_rows.push(*id);
        }
    }
    for id in &without_rows {
        traces.remove(id);
    }
    Ok(traces)
}

/// Traces that unpublished entries above the snapshot add to. An install may purge only their
/// spans: a full purge writes tombstones that are newer than the scores and linked rows that the
/// replay writes again. This does not limit the keyed import before the purge, which can store an
/// older row of the snapshot above the version that the replay writes.
pub(super) fn later_traces(rt: &ShardRaftRuntime, snapshot_index: u64) -> HashSet<TraceId> {
    let later = rt.ownership_unpublished.range(snapshot_index.saturating_add(1)..);
    later.flat_map(|(_, effects)| effects.added.iter().copied()).collect()
}

/// Keep the ownership of unpublished entries above an installed snapshot. They run again after
/// the install, but a second run may report nothing.
pub(super) fn carry_over(
    rt: &ShardRaftRuntime,
    snapshot_index: u64,
    traces: &mut HashSet<TraceId>,
    tombstone_traces: &mut HashSet<TraceId>,
    keys: &mut HashSet<String>,
) {
    let later = rt.ownership_unpublished.range(snapshot_index.saturating_add(1)..);
    for (_, effects) in later {
        traces.extend(&effects.added);
        tombstone_traces.extend(&effects.added);
        keys.extend(effects.keys.iter().cloned());
    }
}

/// Forget every unpublished effect once an installed snapshot and its watermark are durable.
pub(super) fn finish_install(dir: &Path, rt: &mut ShardRaftRuntime) -> Result<()> {
    clear(dir)?;
    rt.ownership_pending_through = 0;
    rt.ownership_unpublished.clear();
    rt.metadata_error_at = None;
    Ok(())
}

/// Keys that unpublished entries may have written.
pub(super) fn unpublished_keys(history: &History) -> impl Iterator<Item = String> + '_ {
    history.values().flat_map(|effects| effects.keys.iter().cloned())
}

/// The caller serializes appends. Truncate even on a sync failure, and report
/// rollback failure so a torn record can never be followed by another append.
pub(super) fn append(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    let len = f.metadata()?.len();
    if let Err(err) = append_and_sync(&mut f, bytes) {
        crate::storage::kernel_io::truncate_and_sync(path, len)?;
        return Err(err.into());
    }
    if len == 0
        && let Some(parent) = path.parent()
    {
        crate::storage::kernel_io::sync_dir(parent)?;
    }
    Ok(())
}

fn append_and_sync(file: &mut fs::File, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(code) = FAIL_APPEND.take() {
        file.write_all(&bytes[..bytes.len() / 2])?;
        return Err(std::io::Error::from_raw_os_error(code));
    }
    file.write_all(bytes)?;
    file.sync_data()
}

#[cfg(test)]
std::thread_local! {
    static FAIL_APPEND: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
std::thread_local! {
    pub(super) static FAIL_STEP: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn fail_step(step: u8) -> Result<()> {
    if FAIL_STEP.get() == step {
        FAIL_STEP.set(0);
        return Err(std::io::Error::from_raw_os_error(5).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{install_real_chunks_onto, read_real_snapshot_chunks, temp_dir};
    use super::*;
    use crate::engine::DbConfig;

    /// One replica of shard 0 in a group of two voters, or the only voter.
    pub(super) struct Replica {
        dir: PathBuf,
        id: u64,
        pub(super) key: Option<KeyRing>,
        pub(super) shared: bool,
        pub(super) alone: bool,
    }

    impl Replica {
        pub(super) fn new(root: &Path, id: u64) -> Self {
            Self {
                dir: root.join(format!("node_{id}")),
                id,
                key: None,
                shared: false,
                alone: false,
            }
        }

        pub(super) fn open(&self) -> Result<Arc<ShardRaftGroup>> {
            ShardRaftGroup::open(self.config()?)
        }

        pub(super) fn config(&self) -> Result<ShardRaftConfig> {
            let mut db = DbConfig::new(self.dir.join("db"));
            db.key_ring = self.key.clone();
            db.async_secondary_indexing = false;
            let mut peers = HashMap::from([(3 - self.id, "127.0.0.1:19991".to_string())]);
            if self.alone {
                peers.clear();
            }
            let mut cfg = ShardRaftConfig::new(
                0,
                self.id,
                "127.0.0.1:0",
                peers,
                self.dir.join("raft"),
                Arc::new(TrajectDb::open(db)?),
            )
            .with_shared_db(self.shared);
            cfg.key_ring = self.key.clone();
            cfg.snapshot_threshold = 0;
            Ok(cfg)
        }
    }

    /// Make node 1 the leader and apply the first entry of its term.
    pub(super) fn lead(group: &ShardRaftGroup) -> Result<u64> {
        let term = {
            let mut rt = group.runtime.lock().unwrap();
            rt.node.start_election()?;
            let term = rt.node.current_term;
            if rt.node.role != RaftRole::Leader {
                let vote = RequestVoteResp {
                    term,
                    vote_granted: true,
                };
                assert!(rt.node.handle_vote_response(2, &vote)?);
            }
            rt.on_became_leader()?;
            rt.node.commit_index = rt.node.last_log_index();
            term
        };
        group.apply_committed()?;
        Ok(term)
    }

    /// Commit an entry on the leader without applying it.
    pub(super) fn commit(group: &ShardRaftGroup, cmd: &MultiRaftCmd) -> Result<u64> {
        let mut rt = group.runtime.lock().unwrap();
        let index = rt.node.propose(cmd.to_log_bytes(1))?;
        rt.node.commit_index = index;
        Ok(index)
    }

    pub(super) fn span(trace_id: TraceId) -> Span {
        Span {
            trace_id,
            span_id: SpanId::new_random(),
            name: "stored".into(),
            start_ns: now_unix_nanos(),
            ..Span::default()
        }
    }

    pub(super) fn spans_of(term: u64, span: &Span) -> MultiRaftCmd {
        MultiRaftCmd::from_spans(term, std::slice::from_ref(span))
    }

    pub(super) fn delete_of(term: u64, trace_id: TraceId) -> MultiRaftCmd {
        MultiRaftCmd::DeleteByFilter {
            fencing_term: term,
            trace_id: Some(trace_id.to_hex()),
            user_id: None,
        }
    }

    fn score(trace_id: TraceId, id: &str) -> EvalScore {
        let now = now_unix_nanos();
        EvalScore {
            score_id: id.into(),
            trace_id,
            span_id: None,
            name: "quality".into(),
            value_num: Some(0.5),
            value_bool: None,
            value_cat: None,
            source: crate::model::eval::ScoreSource::Api,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now,
            version_ns: now,
        }
    }

    /// Store one span in a cold segment whose object store later opens do not attach.
    fn detach_cold_segment(replica: &Replica) -> Result<()> {
        let old_ns = 1_700_000_000_000_000_000u64;
        let mut cfg = DbConfig::new(replica.dir.join("db"));
        cfg.cold_store = Some(Arc::new(crate::storage::object_store::InMemoryObjectStore::new()));
        let db = TrajectDb::open(cfg)?;
        db.ingest_span(Span {
            start_ns: old_ns,
            end_ns: old_ns + 1_000,
            ..span(TraceId::new_random())
        })?;
        db.flush()?;
        db.set_retention_policy(crate::storage::tiering::RetentionPolicy {
            policy_id: "ownership_cold".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: old_ns,
        })?;
        let moved = db.apply_retention(None, None, Some(old_ns + 7_200 * 1_000_000_000))?;
        assert_eq!(moved.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
        Ok(())
    }

    /// Send the leader's whole log and commit index to the follower without applying it there.
    pub(super) fn deliver(leader: &ShardRaftGroup, follower: &ShardRaftGroup) -> Result<()> {
        let rt = leader.runtime.lock().unwrap();
        let req = AppendEntriesReq {
            term: rt.node.current_term,
            leader_id: 1,
            prev_log_index: rt.node.snapshot_index,
            prev_log_term: rt.node.snapshot_term,
            entries: rt.node.log.clone(),
            leader_commit: rt.node.commit_index,
        };
        drop(rt);
        assert!(follower.handle_append_entries_deferred(&req)?.0.success);
        Ok(())
    }

    /// Install the state of the leader on the follower, as a chunk stream or as one payload.
    pub(super) fn install(
        leader: &ShardRaftGroup,
        follower: &ShardRaftGroup,
        stream: bool,
    ) -> Result<u64> {
        let at = leader.force_compact_snapshot()?;
        assert_eq!(send_snapshot(leader, follower, stream)?, at);
        Ok(at)
    }

    /// Install the snapshot that the leader already has. The leader must not have applied any
    /// later entry, because the single payload is read from its store.
    fn send_snapshot(
        leader: &ShardRaftGroup,
        follower: &ShardRaftGroup,
        stream: bool,
    ) -> Result<u64> {
        let at = leader.runtime.lock().unwrap().node.snapshot_index;
        assert_eq!(leader.last_applied_index(), at);
        if stream {
            let (manifest, term, chunks) = read_real_snapshot_chunks(leader)?;
            assert_eq!(manifest.applied_index, at);
            install_real_chunks_onto(follower, &manifest, term, &chunks)?;
            return Ok(at);
        }
        let (mut spans, mut scores) = (Vec::new(), Vec::new());
        for id in leader.owned_traces() {
            spans.extend(leader.db.get_trace_spans(&id)?);
            scores.extend(leader.db.export_scores_for_trace(&id)?);
        }
        let term = leader.runtime.lock().unwrap().node.current_term;
        let payload = ShardSnapshotPayload {
            snapshot_format_version: SNAPSHOT_FORMAT_VERSION,
            shard_id: 0,
            applied_index: at,
            fencing_term: term,
            fencing_leader_id: 1,
            spans,
            scores,
            custom_tables_json: None,
            keyed_tables_json: None,
            builtin_schema_extensions_json: None,
            databases_json: None,
            mv_catalog_json: None,
            dictionaries_json: None,
            lww_tombstones: Vec::new(),
            geo_residency_policies: None,
        };
        let req = InstallSnapshotReq {
            term,
            leader_id: 1,
            last_included_index: at,
            last_included_term: term,
            data: payload.to_bytes(),
        };
        assert!(follower.handle_install_snapshot(&req)?.success);
        Ok(at)
    }

    #[test]
    fn install_removes_a_deleted_trace_whose_first_pass_failed() -> Result<()> {
        for stream in [false, true] {
            for restart in [false, true] {
                // Step 1 stops between the sidecars. Step 4 stops before the journal is written,
                // like a process that ends in the middle of a pass.
                for fail in [1, 4] {
                    let root = temp_dir("ownership_install");
                    let leader = Replica::new(&root, 1).open()?;
                    let term = lead(&leader)?;
                    let gone = TraceId::new_random();
                    let kept = TraceId::new_random();
                    commit(&leader, &MultiRaftCmd::from_spans(term, &[span(gone)]))?;
                    leader.apply_committed()?;
                    let replica = Replica::new(&root, 2);
                    let mut follower = replica.open()?;
                    deliver(&leader, &follower)?;
                    FAIL_STEP.set(fail);
                    assert!(follower.apply_committed().is_err());
                    assert_eq!(FAIL_STEP.get(), 0);
                    if restart {
                        drop(follower);
                        follower = replica.open()?;
                    }
                    assert_eq!(follower.last_applied_index(), 0);
                    assert_eq!(follower.db.get_trace_spans(&gone)?.len(), 1);
                    assert!(!follower.owned_traces().contains(&gone));

                    let delete = MultiRaftCmd::DeleteByFilter {
                        fencing_term: term,
                        trace_id: Some(gone.to_hex()),
                        user_id: None,
                    };
                    for cmd in [delete, MultiRaftCmd::from_spans(term, &[span(kept)])] {
                        commit(&leader, &cmd)?;
                        leader.apply_committed()?;
                    }
                    let at = install(&leader, &follower, stream)?;
                    for reopened in [false, true] {
                        if reopened {
                            drop(follower);
                            follower = replica.open()?;
                        }
                        assert_eq!(follower.last_applied_index(), at);
                        assert!(follower.db.get_trace_spans(&gone)?.is_empty());
                        assert_eq!(follower.db.get_trace_spans(&kept)?.len(), 1);
                        assert_eq!(follower.owned_traces(), HashSet::from([kept]));
                        assert!(!follower.persist_dir.join(PENDING).exists());
                        check_compaction(&follower.runtime.lock().unwrap())?;
                    }
                    drop((leader, follower));
                    let _ = fs::remove_dir_all(root);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn install_after_a_restart_removes_scores_of_a_failed_pass() -> Result<()> {
        for stream in [false, true] {
            // An earlier install that stopped right after its marker must keep the journal.
            for interrupted in [false, true] {
                let root = temp_dir("ownership_install_shared");
                let mut first = Replica::new(&root, 1);
                let mut second = Replica::new(&root, 2);
                first.shared = true;
                second.shared = true;
                let leader = first.open()?;
                let term = lead(&leader)?;
                let gone = span(TraceId::new_random());
                let kept = span(TraceId::new_random());
                let score = EvalScore {
                    score_id: "s1".into(),
                    trace_id: gone.trace_id,
                    span_id: Some(gone.span_id),
                    name: "quality".into(),
                    value_num: Some(0.5),
                    value_bool: None,
                    value_cat: None,
                    source: crate::model::eval::ScoreSource::Api,
                    evaluator_version: "v1".into(),
                    rationale: String::new(),
                    experiment_id: String::new(),
                    dataset_item_id: String::new(),
                    created_ns: gone.start_ns,
                    version_ns: gone.start_ns,
                };
                commit(&leader, &MultiRaftCmd::from_spans(term, std::slice::from_ref(&gone)))?;
                commit(&leader, &MultiRaftCmd::from_scores(term, &[score]))?;
                leader.apply_committed()?;
                let follower = second.open()?;
                deliver(&leader, &follower)?;
                FAIL_STEP.set(2);
                assert!(follower.apply_committed().is_err());
                if interrupted {
                    let marker = follower.persist_dir.join(INSTALL_PENDING_STATE_FILE);
                    persist_install_pending(&marker, 1)?;
                }
                drop(follower);
                let follower = second.open()?;
                assert_eq!(follower.is_snapshot_install_pending(), interrupted);
                assert_eq!(follower.db.get_trace_spans(&gone.trace_id)?.len(), 1);
                assert_eq!(follower.db.export_scores_for_trace(&gone.trace_id)?.len(), 1);

                let delete = MultiRaftCmd::DeleteByFilter {
                    fencing_term: term,
                    trace_id: Some(gone.trace_id.to_hex()),
                    user_id: None,
                };
                for cmd in [delete, MultiRaftCmd::from_spans(term, std::slice::from_ref(&kept))] {
                    commit(&leader, &cmd)?;
                    leader.apply_committed()?;
                }
                let at = install(&leader, &follower, stream)?;
                assert_eq!(follower.last_applied_index(), at);
                assert!(!follower.is_snapshot_install_pending());
                assert!(follower.db.get_trace_spans(&gone.trace_id)?.is_empty());
                assert!(follower.db.export_scores_for_trace(&gone.trace_id)?.is_empty());
                assert_eq!(follower.db.get_trace_spans(&kept.trace_id)?.len(), 1);
                assert_eq!(follower.owned_traces(), HashSet::from([kept.trace_id]));
                assert!(!follower.persist_dir.join(PENDING).exists());
                drop((leader, follower));
                let _ = fs::remove_dir_all(root);
            }
        }
        Ok(())
    }

    #[test]
    fn install_below_a_failed_pass_keeps_the_later_effects() -> Result<()> {
        for stream in [false, true] {
            for shared in [false, true] {
                for restart in [false, true] {
                    let root = temp_dir("ownership_install_below");
                    let mut first = Replica::new(&root, 1);
                    let mut replica = Replica::new(&root, 2);
                    first.shared = shared;
                    replica.shared = shared;
                    let leader = first.open()?;
                    let term = lead(&leader)?;
                    let mut follower = replica.open()?;
                    // Above the snapshot, the first trace gets one more span and the last one, which
                    // is stored and deleted below it, gets a score.
                    let [old, new, mut again] = [(); 3].map(|()| span(TraceId::new_random()));
                    again.output_text = "long value ".repeat(1_000);
                    for cmd in [
                        spans_of(term, &old),
                        spans_of(term, &again),
                        delete_of(term, again.trace_id),
                    ] {
                        commit(&leader, &cmd)?;
                    }
                    leader.apply_committed()?;
                    deliver(&leader, &follower)?;
                    let at = leader.force_compact_snapshot()?;
                    commit(&leader, &spans_of(term, &new))?;
                    commit(&leader, &spans_of(term, &span(old.trace_id)))?;
                    let scores = [
                        score(new.trace_id, "s1"),
                        score(again.trace_id, "s2"),
                        score(old.trace_id, "s3"),
                    ];
                    let through = commit(&leader, &MultiRaftCmd::from_scores(term, &scores))?;
                    deliver(&leader, &follower)?;
                    FAIL_STEP.set(1);
                    assert!(follower.apply_committed().is_err());
                    assert_eq!(FAIL_STEP.get(), 0);
                    assert_eq!(follower.last_applied_index(), 0);
                    assert_eq!(follower.runtime.lock().unwrap().ownership_pending_through, through);
                    // A retry can store the first entries again and stop before the delete.
                    follower.db.ingest_spans(vec![again.clone()])?;
                    let values = follower.db.trace_row_value_refs(&again.trace_id)?;
                    assert!(!values.is_empty());
                    if restart {
                        // The commit index starts again at the watermark, so the older snapshot
                        // still installs.
                        drop(follower);
                        follower = replica.open()?;
                    } else {
                        // A retry that stops in the engine halts apply, and the leader repairs a
                        // halted replica with the snapshot it already has.
                        follower.runtime.lock().unwrap().apply_halted = true;
                    }
                    assert_eq!(send_snapshot(&leader, &follower, stream)?, at);
                    let queued = follower.db.test_reclaim_pending_hashes()?;
                    assert!(values.iter().all(|hash| queued.contains(hash)));
                    // Without a restart the commit index is known, so the install runs the later
                    // entries again right away.
                    let applied = if restart { at } else { through };
                    let all = HashSet::from([old.trace_id, new.trace_id, again.trace_id]);
                    for (reopened, applied) in [(false, applied), (true, applied), (false, through)] {
                        if reopened {
                            drop(follower);
                            follower = replica.open()?;
                        }
                        if applied == through && follower.last_applied_index() < through {
                            deliver(&leader, &follower)?;
                            follower.apply_committed()?;
                        }
                        let case = format!("stream {stream} shared {shared} restart {restart}");
                        assert_eq!(follower.last_applied_index(), applied, "{case}");
                        assert_eq!(follower.owned_traces(), all, "{case}");
                        let replayed = usize::from(applied == through);
                        for (stored, spans) in [(&old, 1 + replayed), (&new, 1), (&again, 0)] {
                            let id = stored.trace_id;
                            assert_eq!(follower.db.get_trace_spans(&id)?.len(), spans, "{case}");
                            assert_eq!(follower.db.export_scores_for_trace(&id)?.len(), 1, "{case}");
                        }
                    }
                    drop((leader, follower));
                    let _ = fs::remove_dir_all(root);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn a_claimed_trace_stays_known_after_a_stop_behind_the_raft_snapshot() -> Result<()> {
        for stream in [false, true] {
            // Step 1 leaves a journal, step 4 leaves only the log entries. A shared store reads
            // the journal only.
            for (fail, shared) in [(1, false), (4, false), (1, true)] {
                let root = temp_dir("ownership_claim_stop");
                let mut first = Replica::new(&root, 1);
                let mut replica = Replica::new(&root, 2);
                first.shared = shared;
                replica.shared = shared;
                let leader = first.open()?;
                let term = lead(&leader)?;
                let follower = replica.open()?;
                let kept = span(TraceId::new_random());
                let gone = span(TraceId::new_random());
                commit(&leader, &spans_of(term, &kept))?;
                leader.apply_committed()?;
                deliver(&leader, &follower)?;
                follower.apply_committed()?;
                commit(&leader, &spans_of(term, &gone))?;
                let mark = score(gone.trace_id, "s1");
                commit(&leader, &MultiRaftCmd::from_scores(term, std::slice::from_ref(&mark)))?;
                leader.apply_committed()?;
                deliver(&leader, &follower)?;
                FAIL_STEP.set(fail);
                assert!(follower.apply_committed().is_err());
                drop(follower);
                let follower = replica.open()?;
                assert_eq!(follower.owned_traces(), HashSet::from([kept.trace_id]));

                // The snapshot still carries the trace, so the import adds no owned trace.
                FAIL_STEP.set(5);
                assert!(install(&leader, &follower, stream).is_err());
                assert_eq!(FAIL_STEP.get(), 0);
                drop(follower);
                let follower = replica.open()?;
                assert!(follower.is_snapshot_install_pending());
                // The Raft snapshot covers the entries, so neither the journal nor the log names
                // the trace any more.
                assert!(!follower.persist_dir.join(PENDING).exists());
                assert!(follower.runtime.lock().unwrap().node.log.is_empty());
                let both = HashSet::from([kept.trace_id, gone.trace_id]);
                assert_eq!(follower.owned_traces(), both, "stream {stream} step {fail}");
                let key = format!("1:{}", mark.lsm_key());
                assert_eq!(follower.runtime.lock().unwrap().owned_keys.contains(&key), shared);

                commit(&leader, &delete_of(term, gone.trace_id))?;
                leader.apply_committed()?;
                let at = install(&leader, &follower, stream)?;
                assert_eq!(follower.last_applied_index(), at);
                assert!(!follower.is_snapshot_install_pending());
                assert!(follower.db.get_trace_spans(&gone.trace_id)?.is_empty());
                assert!(follower.db.export_scores_for_trace(&gone.trace_id)?.is_empty());
                assert_eq!(follower.db.get_trace_spans(&kept.trace_id)?.len(), 1);
                assert_eq!(follower.owned_traces(), HashSet::from([kept.trace_id]));
                drop((leader, follower));
                let _ = fs::remove_dir_all(root);
            }
        }
        Ok(())
    }

    #[test]
    fn install_purges_no_trace_that_only_the_unapplied_log_names() -> Result<()> {
        for stream in [false, true] {
            let root = temp_dir("ownership_unapplied_tail");
            let leader = Replica::new(&root, 1).open()?;
            let term = lead(&leader)?;
            let replica = Replica::new(&root, 2);
            // A trace purge refuses while a cold segment is detached, so one that is not needed
            // would stop the install.
            detach_cold_segment(&replica)?;
            let follower = replica.open()?;
            assert!(follower.db.has_pending_cold_segments()?);
            let gone = span(TraceId::new_random());
            let kept = span(TraceId::new_random());
            commit(&leader, &spans_of(term, &gone))?;
            commit(&leader, &MultiRaftCmd::from_scores(term, &[score(gone.trace_id, "s1")]))?;
            leader.apply_committed()?;
            // The follower stores the entries and stops before it applies them. After the restart
            // it cannot tell whether they ran.
            let tail = leader.last_applied_index();
            deliver(&leader, &follower)?;
            drop(follower);
            let follower = replica.open()?;
            assert_eq!(follower.last_applied_index(), 0);
            assert_eq!(follower.runtime.lock().unwrap().apply_results.attempted_through(), tail);
            for cmd in [delete_of(term, gone.trace_id), spans_of(term, &kept)] {
                commit(&leader, &cmd)?;
            }
            leader.apply_committed()?;
            let at = install(&leader, &follower, stream)?;
            assert_eq!(follower.last_applied_index(), at);
            assert!(!follower.is_snapshot_install_pending());
            assert!(follower.db.has_pending_cold_segments()?);
            assert_eq!(follower.owned_traces(), HashSet::from([kept.trace_id]));
            drop((leader, follower));
            let _ = fs::remove_dir_all(root);
        }
        Ok(())
    }

    #[test]
    fn effects_survive_a_failed_journal_write() -> Result<()> {
        for key in [None, Some(KeyRing::new(1, [23; 32]))] {
            let root = temp_dir("ownership_journal_write");
            let mut replica = Replica::new(&root, 1);
            replica.key = key.clone();
            replica.shared = true;
            let g = replica.open()?;
            let term = lead(&g)?;
            // No shard owns this memory, so only the delete can record its key. The second run
            // of the delete finds no row and touches nothing.
            let memory = r#"{"memory_id":"m1","user_id":"u1","valid_from_ns":1,"recorded_ns":100,"content":"c"}"#;
            g.db.put_memory(crate::memory::MemoryRecord::from_json(&json::parse(memory)?)?)?;
            let before = g.last_applied_index();
            let at = commit(
                &g,
                &MultiRaftCmd::DeleteByFilter {
                    fencing_term: term,
                    trace_id: None,
                    user_id: Some("u1".into()),
                },
            )?;
            FAIL_STEP.set(4);
            assert!(g.apply_committed().is_err());
            assert_eq!(FAIL_STEP.get(), 0, "the journal write must have failed");
            assert!(!g.persist_dir.join(PENDING).exists());
            assert_eq!(g.last_applied_index(), before);
            {
                let rt = g.runtime.lock().unwrap();
                assert!(!rt.owned_keys.contains("7:m1"));
                assert!(check_compaction(&rt).is_err());
            }
            g.apply_committed()?;
            assert_eq!(g.last_applied_index(), at);
            {
                let rt = g.runtime.lock().unwrap();
                assert!(rt.owned_keys.contains("7:m1"));
                assert!(rt.ownership_unpublished.is_empty());
                check_compaction(&rt)?;
            }
            assert!(!g.persist_dir.join(PENDING).exists());
            drop(g);
            let g = replica.open()?;
            assert!(g.runtime.lock().unwrap().owned_keys.contains("7:m1"));
            drop(g);
            let _ = fs::remove_dir_all(root);
        }
        Ok(())
    }

    #[test]
    fn a_failed_ownership_recovery_is_reported_and_retried() -> Result<()> {
        let root = temp_dir("ownership_recovery_report");
        let g = Replica::new(&root, 1).open()?;
        let term = lead(&g)?;
        let id = TraceId::new_random();
        let at = commit(&g, &MultiRaftCmd::from_spans(term, &[span(id)]))?;
        FAIL_STEP.set(1);
        assert!(g.apply_committed().is_err());
        let journal = g.persist_dir.join(PENDING);
        let bytes = fs::read(&journal)?;
        fs::write(&journal, b"damaged")?;
        assert!(g.apply_committed().is_err());
        {
            let rt = g.runtime.lock().unwrap();
            let shown = rt.last_apply_error.as_deref().unwrap_or_default();
            assert!(shown.contains("ownership recovery"), "{shown}");
            assert!(rt.metadata_error_at.is_some());
            assert!(!rt.owned_traces.contains(&id));
        }
        fs::write(&journal, bytes)?;
        g.apply_committed()?;
        assert_eq!(g.last_applied_index(), at);
        let rt = g.runtime.lock().unwrap();
        assert!(rt.last_apply_error.is_none());
        assert!(rt.owned_traces.contains(&id));
        drop(rt);
        drop(g);
        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn a_log_that_lost_its_end_is_sent_again_unless_the_voter_is_alone() -> Result<()> {
        // Step 1 stops between the sidecars.
        for sealed in [false, true] {
            for in_parts in [false, true] {
                let root = temp_dir("ownership_short_log");
                let leader = Replica::new(&root, 1).open()?;
                let term = lead(&leader)?;
                let (gone, kept) = (TraceId::new_random(), TraceId::new_random());
                let first = commit(&leader, &MultiRaftCmd::from_spans(term, &[span(gone)]))?;
                let mut replica = Replica::new(&root, 2);
                replica.key = sealed.then(|| KeyRing::new(1, [23; 32]));
                let follower = replica.open()?;
                deliver(&leader, &follower)?;
                let log = follower.persist_dir.join("raft_log.bin");
                let len = fs::metadata(&log)?.len();
                commit(&leader, &delete_of(term, gone))?;
                let last = commit(&leader, &MultiRaftCmd::from_spans(term, &[span(kept)]))?;
                deliver(&leader, &follower)?;
                FAIL_STEP.set(1);
                assert!(follower.apply_committed().is_err());
                assert_eq!(FAIL_STEP.get(), 0);
                drop(follower);
                OpenOptions::new().write(true).open(&log)?.set_len(len)?;

                let follower = replica.open()?;
                assert!(!follower.is_snapshot_install_pending());
                assert_eq!(follower.last_applied_index(), 0);
                {
                    let rt = follower.runtime.lock().unwrap();
                    assert_eq!(rt.node.last_log_index(), first);
                    assert_eq!(rt.ownership_pending_through, last);
                    assert!(check_compaction(&rt).is_err());
                }
                if in_parts {
                    let heartbeat = AppendEntriesReq {
                        term,
                        leader_id: 1,
                        prev_log_index: first,
                        prev_log_term: term,
                        entries: Vec::new(),
                        leader_commit: first,
                    };
                    assert!(follower.handle_append_entries_deferred(&heartbeat)?.0.success);
                    follower.apply_committed()?;
                    assert_eq!(follower.last_applied_index(), first);
                    let rt = follower.runtime.lock().unwrap();
                    assert_eq!(rt.ownership_pending_through, last);
                    assert!(check_compaction(&rt).is_err());
                }
                deliver(&leader, &follower)?;
                follower.apply_committed()?;
                let mut follower = follower;
                for reopened in [false, true] {
                    if reopened {
                        drop(follower);
                        follower = replica.open()?;
                    }
                    assert_eq!(follower.last_applied_index(), last);
                    assert!(follower.db.get_trace_spans(&gone)?.is_empty());
                    assert_eq!(follower.db.get_trace_spans(&kept)?.len(), 1);
                    assert_eq!(follower.owned_traces(), HashSet::from([kept]));
                    assert!(!follower.persist_dir.join(PENDING).exists());
                    check_compaction(&follower.runtime.lock().unwrap())?;
                }
                drop((leader, follower));
                let _ = fs::remove_dir_all(root);
            }
        }

        // Nobody can send the entries to a voter without peers.
        let root = temp_dir("ownership_short_log_alone");
        let mut replica = Replica::new(&root, 1);
        replica.alone = true;
        let g = replica.open()?;
        let term = lead(&g)?;
        let log = g.persist_dir.join("raft_log.bin");
        let len = fs::metadata(&log)?.len();
        commit(&g, &MultiRaftCmd::from_spans(term, &[span(TraceId::new_random())]))?;
        FAIL_STEP.set(1);
        assert!(g.apply_committed().is_err());
        drop(g);
        OpenOptions::new().write(true).open(&log)?.set_len(len)?;
        assert!(matches!(replica.open(), Err(DbError::Corruption(_))));
        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn ownership_partial_append_rewinds_and_ambiguous_records_fail_closed() -> Result<()> {
        let dir = temp_dir("ownership_partial");
        fs::create_dir_all(&dir)?;
        let trace_path = dir.join(TRACES);
        let trace = TraceId::new_random();
        let raw = format!("{}\n", trace.to_hex());
        fs::write(&trace_path, &raw)?;
        for errno in [5, 28] {
            FAIL_APPEND.set(Some(errno));
            assert!(append_owned_traces_delta(&trace_path, &[], &[trace]).is_err());
            assert_eq!(fs::read_to_string(&trace_path)?, raw);
            for key in [None, Some(KeyRing::new(1, [17; 32]))] {
                let key_path = dir.join(KEYS);
                let keys = HashSet::from(["one".to_string()]);
                persist_owned_keys(&key_path, 8, &keys, key.as_ref())?;
                let original = fs::read(&key_path)?;
                FAIL_APPEND.set(Some(errno));
                assert!(
                    append_owned_keys_delta(&key_path, 8, &["two".into()], key.as_ref()).is_err()
                );
                assert_eq!(fs::read(&key_path)?, original);
                assert_eq!(load_owned_keys(&key_path, 8, key.as_ref())?, Some(keys));
            }
        }
        for tail in [
            "+",
            "+123",
            "abc\n",
            "-\n",
            "+\n",
            "abcdefgh123456781234567812345678\n",
            "12345678123456781234567812345678",
        ] {
            fs::write(&trace_path, format!("{raw}{tail}"))?;
            assert!(matches!(
                load_owned_traces(&trace_path, 8, None),
                Err(DbError::Corruption(_))
            ));
        }
        fs::write(&trace_path, &raw)?;
        let mut undo = Undo::new(10, 10);
        undo.capture(&dir, TRACES, false)?;
        undo.save(&dir, 8, None)?;
        fs::write(&trace_path, format!("{raw}-1234"))?;
        assert_eq!(recover(&dir, 8, None, 9)?, 10);
        assert_eq!(
            load_owned_traces(&trace_path, 8, None)?,
            Some(HashSet::from([trace]))
        );
        assert_eq!(recover(&dir, 8, None, 9)?, 10);
        assert_eq!(recover(&dir, 8, None, 10)?, 0);
        let _ = fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn ownership_redo_retains_effects_when_an_idempotent_retry_touches_nothing() -> Result<()> {
        for key in [None, Some(KeyRing::new(1, [7; 32]))] {
            let dir = temp_dir("ownership_redo");
            let kr = key.as_ref();
            let trace = TraceId::new_random();
            let id = "7:identifier\nwith\nnewlines".to_string();
            let mut first = Changes::default();
            first.record(8, vec![trace], None, vec![id.clone()]);
            first.record(9, vec![], Some(trace), vec![]);
            let mut undo = Undo::new(9, 9);
            undo.history = first.history;
            undo.save(&dir, 3, kr)?;
            let bytes = fs::read(dir.join(PENDING))?;
            if kr.is_some() {
                assert!(is_aead_envelope(&bytes));
                assert!(!bytes.windows(10).any(|part| part == b"identifier"));
            }
            recover(&dir, 3, kr, 7)?;
            let mut next = Changes {
                history: Undo::load(&dir, 3, kr)?.unwrap().history,
                ..Changes::default()
            };
            next.record(8, vec![], None, vec![]);
            assert_eq!(next.membership.get(&trace), Some(&true));
            assert!(next.keys.contains(&id));
            next.record(9, vec![], None, vec![]);
            assert_eq!(next.membership.get(&trace), Some(&false));
            assert!(next.tombstones.contains(&trace));
            assert_eq!(recover(&dir, 3, kr, 8)?, 9);
            assert_eq!(Undo::load(&dir, 3, kr)?.unwrap().history.len(), 1);
            let _ = fs::remove_dir_all(dir);
        }
        Ok(())
    }

    #[test]
    fn ownership_undo_restores_joint_trace_key_and_scope_state() -> Result<()> {
        for key in [None, Some(KeyRing::new(1, [19; 32]))] {
            let dir = temp_dir("ownership_joint");
            let kr = key.as_ref();
            let before = HashSet::from([TraceId::new_random()]);
            let after = HashSet::from([TraceId::new_random()]);
            let mut scope = before.clone();
            scope.extend(&after);
            let keys = HashSet::from(["key-1".to_owned()]);
            for name in [TRACES, TOMBS] {
                persist_owned_traces(&dir.join(name), 7, &before, kr)?;
            }
            persist_owned_keys(&dir.join(KEYS), 7, &keys, kr)?;
            let mut undo = Undo::new(4, 4);
            for name in [TOMBS, TRACES, KEYS] {
                undo.capture(&dir, name, kr.is_some())?;
            }
            undo.save(&dir, 7, kr)?;
            if kr.is_some() {
                persist_owned_traces(&dir.join(TOMBS), 7, &scope, kr)?;
                persist_owned_traces(&dir.join(TRACES), 7, &after, kr)?;
                let wrong = KeyRing::new(1, [20; 32]);
                assert!(recover(&dir, 7, Some(&wrong), 3).is_err());
            } else {
                let added = *after.iter().next().unwrap();
                let removed = *before.iter().next().unwrap();
                append_owned_traces_delta(&dir.join(TOMBS), &[added], &[])?;
                append_owned_traces_delta(&dir.join(TRACES), &[added], &[removed])?;
            }
            append_owned_keys_delta(&dir.join(KEYS), 7, &["key-2".into()], kr)?;
            assert_eq!(recover(&dir, 7, kr, 3)?, 4);
            for name in [TRACES, TOMBS] {
                assert_eq!(
                    load_owned_traces(&dir.join(name), 7, kr)?,
                    Some(before.clone())
                );
            }
            assert_eq!(load_owned_keys(&dir.join(KEYS), 7, kr)?, Some(keys));
            let _ = fs::remove_dir_all(dir);
        }
        Ok(())
    }
}
