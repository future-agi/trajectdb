//! Local ownership committed with the applied watermark. All writers hold apply_lock.
use super::*;

const PENDING: &str = "ownership_pending.state";
const TRACES: &str = "owned_traces.state";
const TOMBS: &str = "tombstone_traces.state";
const KEYS: &str = "owned_keys.state";

// Some writes are idempotent on retry (for example an already-created catalog object).
// Their second execution need not touch any keys. Keep the original local effects indexed
// by successful entry so a shorter replay can publish just its own prefix.
#[derive(Default)]
struct Effects {
    added: HashSet<TraceId>,
    removed: Option<TraceId>,
    keys: HashSet<String>,
}

type History = BTreeMap<u64, Effects>;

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

    pub(super) fn publish(self, rt: &mut ShardRaftRuntime) {
        self.update_membership(&mut rt.owned_traces);
        rt.tombstone_traces.extend(self.tombs);
        rt.owned_keys.extend(self.keys);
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
        undo.save(dir, shard, kr)?;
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
    let Some(mut undo) = Undo::load(dir, shard, kr)? else {
        return Ok(0);
    };
    if applied >= undo.through || dir.join(INSTALL_PENDING_STATE_FILE).try_exists()? {
        // A snapshot install has its own durable recovery boundary and owns these files.
        clear(dir)?;
        return Ok(0);
    }
    if applied < undo.index {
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

pub(super) fn retry(group: &ShardRaftGroup, applied: u64) -> Result<Changes> {
    let dir = &group.persist_dir;
    let kr = group.key_ring.as_ref();
    recover(dir, group.shard_id, kr, applied)?;
    let history = Undo::load(dir, group.shard_id, kr)?
        .map(|u| u.history)
        .unwrap_or_default();
    Ok(Changes {
        history,
        ..Changes::default()
    })
}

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

/// The caller serializes appends. Truncate even on a sync failure, and report
/// rollback failure so a torn record can never be followed by another append.
pub(super) fn append(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    let len = f.metadata()?.len();
    if let Err(err) = append_and_sync(&mut f, bytes) {
        f.set_len(len)?;
        f.sync_data()?;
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
fn fail_step(step: u8) -> Result<()> {
    if FAIL_STEP.get() == step {
        FAIL_STEP.set(0);
        return Err(std::io::Error::from_raw_os_error(5).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::temp_dir;
    use super::*;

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
