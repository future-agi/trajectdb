//! Repair of plaintext ownership sidecars that an earlier build left damaged.
//!
//! Its appends had no rollback. A short write left a cut record at the end of the file, and the
//! next append joined that record to a whole one. A retry in the same process did not write the
//! cut record again, so the applied watermark can already be past it.
use super::*;

const COPY_SUFFIX: &str = ".damaged";

/// Line of the install marker that a repair writes. An install replaces the whole marker before
/// it changes the store, so the line tells an operator that the stored rows are complete. Older
/// builds skip it.
const LOST_RECORDS: &str = "reason=ownership_records\n";

/// Digits of a cut record that are enough to identify its trace.
const NAMED_DIGITS: usize = 8;

/// A trace that was added (`true`) or removed.
type Record = (bool, TraceId);

/// A record without its line end, or text that is no record at all.
struct Piece {
    text: Vec<u8>,
    /// Number of whole records in front of it.
    at: usize,
}

#[derive(Default)]
struct Scan {
    records: Vec<Record>,
    pieces: Vec<Piece>,
}

/// Trace changes of a log entry, read from its command without running it.
struct Logged {
    index: u64,
    added: Vec<TraceId>,
    /// The removed trace, and whether every applied entry of this kind removed it.
    removed: Option<(TraceId, bool)>,
}

pub(in crate::cluster::multi_raft) struct SidecarRepair<'a> {
    pub(in crate::cluster::multi_raft) dir: &'a Path,
    pub(in crate::cluster::multi_raft) shard: u32,
    pub(in crate::cluster::multi_raft) node_id: u64,
    /// Key ring that the sidecars are read and written with.
    pub(in crate::cluster::multi_raft) read: Option<&'a KeyRing>,
    /// Key ring that seals the copy of a damaged file.
    pub(in crate::cluster::multi_raft) seal: Option<&'a KeyRing>,
    pub(in crate::cluster::multi_raft) node: &'a RaftNode,
    pub(in crate::cluster::multi_raft) applied: u64,
    pub(in crate::cluster::multi_raft) shared: bool,
    pub(in crate::cluster::multi_raft) db: &'a TrajectDb,
}

fn parse_record(text: &[u8]) -> Option<Record> {
    let (added, hex) = match text {
        [b'+', hex @ ..] => (true, hex),
        [b'-', hex @ ..] => (false, hex),
        hex => (true, hex),
    };
    if hex.len() != 32 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let id = TraceId::from_hex(std::str::from_utf8(hex).ok()?).ok()?;
    Some((added, id))
}

fn traces_are_whole(raw: &[u8]) -> bool {
    raw.split_inclusive(|&b| b == b'\n')
        .all(|line| line.strip_suffix(b"\n").and_then(parse_record).is_some())
}

/// A crash can leave zero bytes where an append was never flushed.
fn without_zero_fill(text: &[u8]) -> &[u8] {
    let len = text.iter().rposition(|&b| b != 0).map_or(0, |last| last + 1);
    &text[..len]
}

impl Scan {
    fn new(raw: &[u8]) -> Self {
        let mut scan = Self::default();
        for line in raw.split_inclusive(|&b| b == b'\n') {
            let ended = line.ends_with(b"\n");
            let mut rest = line.strip_suffix(b"\n").unwrap_or(line);
            loop {
                // A sign inside a line starts the record that a later append joined to it.
                let next = rest
                    .iter()
                    .skip(1)
                    .position(|b| matches!(b, b'+' | b'-'))
                    .map(|at| at + 1);
                let (text, after) = rest.split_at(next.unwrap_or(rest.len()));
                let record = parse_record(text);
                if next.is_some() || ended {
                    scan.records.extend(record);
                }
                if next.is_some() || !ended || record.is_none() {
                    scan.pieces.push(Piece {
                        text: without_zero_fill(text).to_vec(),
                        at: scan.records.len(),
                    });
                }
                if next.is_none() {
                    break;
                }
                rest = after;
            }
        }
        scan
    }

    fn traces(&self) -> HashSet<TraceId> {
        let mut set = HashSet::new();
        for &(added, id) in &self.records {
            if added {
                set.insert(id);
            } else {
                set.remove(&id);
            }
        }
        set
    }

    /// Whether the rest of the file or the retained log still holds every cut record. That
    /// covers the whole append it belonged to: a pass that ran again repeated all its records,
    /// and otherwise the log still holds the entries that followed this one in the pass.
    fn recovered(&self, log: &[Logged]) -> bool {
        let present = self.traces();
        self.pieces.iter().all(|piece| self.piece_recovered(piece, &present, log))
    }

    fn piece_recovered(&self, piece: &Piece, present: &HashSet<TraceId>, log: &[Logged]) -> bool {
        let missing = |entry: &Logged, named: &dyn Fn(&TraceId) -> bool, added: bool| {
            if added {
                entry.added.iter().any(|id| named(id) && !present.contains(id))
            } else {
                entry.removed.is_some_and(|(id, _)| named(&id) && present.contains(&id))
            }
        };
        let (added, digits) = match piece.text.as_slice() {
            [] => {
                let any = |_: &TraceId| true;
                return log.iter().any(|e| missing(e, &any, true) || missing(e, &any, false));
            }
            [b'+', digits @ ..] => (true, digits),
            [b'-', digits @ ..] => (false, digits),
            _ => return false,
        };
        let named = |id: &TraceId| id.to_hex().as_bytes().starts_with(digits);
        if digits.len() < NAMED_DIGITS {
            return log.iter().any(|entry| missing(entry, &named, added));
        }
        // After a crash the pass ran again. Its next record of this trace is then the same one.
        let repeated = self.records[piece.at..]
            .iter()
            .find(|(_, id)| named(id))
            .is_some_and(|(again, _)| *again == added);
        repeated
            || log.iter().any(|entry| {
                if added {
                    entry.added.iter().any(named)
                } else {
                    entry.removed.is_some_and(|(id, _)| named(&id))
                }
            })
    }
}

/// Whether a cut record starts with enough digits of this trace.
fn names(piece: &Piece, id: &TraceId) -> bool {
    piece.text.strip_prefix(b"+").is_some_and(|digits| {
        digits.len() >= NAMED_DIGITS && id.to_hex().as_bytes().starts_with(digits)
    })
}

fn removed_trace(cmd: &MultiRaftCmd) -> Option<(TraceId, bool)> {
    match cmd {
        MultiRaftCmd::DeleteByFilter { trace_id: Some(id), .. } => {
            TraceId::parse_flexible(id).ok().map(|id| (id, true))
        }
        MultiRaftCmd::ApplyLocalHttpWrite { method, path, .. }
            if method.eq_ignore_ascii_case("DELETE") =>
        {
            let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
            let ["api", "v1", "traces", id] = segments.as_slice() else {
                return None;
            };
            let (id, _) = TraceId::parse_lossless(id);
            (!id.is_zero()).then_some((id, false))
        }
        _ => None,
    }
}

fn parse_key(line: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(line).ok()?.trim();
    let value = json::parse(text.strip_prefix('+').unwrap_or(text)).ok()?;
    value.as_str().map(str::to_owned)
}

#[derive(Default)]
struct KeyScan {
    keys: HashSet<String>,
    /// The last line, when a short write cut it.
    cut: Option<Vec<u8>>,
    /// The key of that line, when it lacks only its end.
    last: Option<String>,
    /// Some other line does not hold a key.
    broken: bool,
}

fn scan_keys(raw: &[u8]) -> KeyScan {
    let mut scan = KeyScan::default();
    for line in raw.split_inclusive(|&b| b == b'\n') {
        let Some(body) = line.strip_suffix(b"\n") else {
            let tail = without_zero_fill(line);
            scan.broken |= !tail.is_empty() && !is_torn_owned_keys_delta_prefix(tail);
            scan.last = parse_key(tail);
            scan.cut = Some(tail.to_vec());
            continue;
        };
        if let Some(key) = parse_key(body) {
            scan.keys.insert(key);
        } else if !body.trim_ascii().is_empty() {
            scan.broken = true;
            // Keep a whole record that a later append joined to a cut one.
            let joined = (1..body.len()).filter(|&at| body[at..].starts_with(b"+\""));
            scan.keys.extend(joined.filter_map(|at| parse_key(&body[at..])).next());
        }
    }
    scan
}

fn keys_are_whole(raw: &[u8]) -> bool {
    let cut = !raw.ends_with(b"\n")
        && (raw.contains(&b'\n') || is_torn_owned_keys_delta_prefix(raw));
    !cut && parse_owned_keys_lines(raw, &mut HashSet::new()).is_ok()
}

fn copy_aad(shard: u32) -> Vec<u8> {
    format!("raft:ownership_damaged:{shard}").into_bytes()
}

/// Keep the damaged bytes under a name that no loader reads.
pub(super) fn set_aside(
    dir: &Path,
    shard: u32,
    name: &str,
    raw: &[u8],
    seal: Option<&KeyRing>,
) -> Result<()> {
    let path = dir.join(format!("{name}{COPY_SUFFIX}"));
    match seal.filter(|key| key.has_master_key()) {
        Some(key) => atomic_write_file(&path, &key.encrypt(&copy_aad(shard), raw)?),
        None => atomic_write_file(&path, raw),
    }
}

/// Seal copies that were set aside before the shard moved to encrypted files.
pub(in crate::cluster::multi_raft) fn seal_copies(
    dir: &Path,
    shard: u32,
    key: &KeyRing,
) -> Result<()> {
    for name in [TRACES, TOMBS, KEYS, PENDING] {
        match fs::read(dir.join(format!("{name}{COPY_SUFFIX}"))) {
            Ok(raw) if !is_aead_envelope(&raw) => set_aside(dir, shard, name, &raw, Some(key))?,
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

impl SidecarRepair<'_> {
    /// Rewrite damaged plaintext sidecars before the strict loaders read them. A sealed file is
    /// left alone, so one that does not authenticate still refuses the shard.
    ///
    /// Records that neither the file nor the retained log holds are lost. A replica with peers
    /// then waits for a snapshot of the leader, as after an interrupted install. A single voter
    /// has no such peer and its rows are intact, so it keeps running on what it can rebuild.
    pub(in crate::cluster::multi_raft) fn run(&self) -> Result<()> {
        let traces = self.damaged(TRACES, traces_are_whole)?;
        let tombs = self.damaged(TOMBS, traces_are_whole)?;
        let keys = self.damaged(KEYS, keys_are_whole)?;
        let alone = self.node.peers.is_empty();
        let mut lost = false;

        let mut owned = None;
        let mut scope = None;
        if traces.is_some() || tombs.is_some() {
            let log = self.logged();
            let recovered = |scan: &Scan| log.as_ref().is_some_and(|log| scan.recovered(log));
            let log_entries = log.as_deref().unwrap_or_default();
            let ran = || log_entries.iter().filter(|entry| entry.index <= self.applied);
            let mut all = match &tombs {
                Some(raw) => {
                    let scan = Scan::new(raw);
                    lost |= self.shared && !recovered(&scan);
                    scan.traces()
                }
                None => load_owned_traces(&self.dir.join(TOMBS), self.shard, self.read)?
                    .unwrap_or_default(),
            };
            for entry in ran() {
                all.extend(&entry.added);
            }
            // The set scopes stored tombstones. A store of a single shard names all of them.
            if !self.shared
                && let Some((tombstones, key)) = self.db.snapshot_durable_lww_tombstones()?
            {
                tombstones.for_each_active_key(key.as_ref(), |row, _| {
                    all.insert(row.trace_id);
                })?;
            }

            if let Some(raw) = &traces {
                let scan = Scan::new(raw);
                let present = scan.traces();
                let mut set = present.clone();
                // Every record since the last rewrite of this file came from an entry that the
                // log still holds. The last change of a trace decides.
                for entry in ran() {
                    set.extend(&entry.added);
                    if let Some((id, certain)) = entry.removed
                        && (certain || !present.contains(&id))
                    {
                        set.remove(&id);
                    }
                }
                if !recovered(&scan) {
                    lost = true;
                    self.claim_stored(&scan, &all, alone, &mut set)?;
                }
                owned = Some(set);
            }
            scope = Some(all);
        }
        let owned_keys = keys.as_ref().map(|raw| {
            let KeyScan { mut keys, cut, last, broken } = scan_keys(raw);
            if self.shared {
                let logged = |through| {
                    rebuild_owned_keys_from_snapshot_and_log(
                        self.shard,
                        self.read,
                        self.node,
                        through,
                    )
                };
                let ran = logged(self.applied);
                // The replay writes a cut key again if only entries above the watermark name it.
                // The log does not name every key of an applied entry, so others can be missing.
                let back = cut.is_none_or(|tail| {
                    self.replays_unnamed_keys()
                        || logged(u64::MAX).into_iter().any(|key| {
                            let line = format!("+{}", JsonValue::String(key.clone()).to_canonical_string());
                            !keys.contains(&key)
                                && !ran.contains(&key)
                                && line.as_bytes().starts_with(&tail)
                        })
                });
                lost |= broken || !back;
                keys.extend(ran);
            }
            keys.extend(last);
            keys
        });

        let mut names = Vec::new();
        for (name, raw) in [(TRACES, &traces), (TOMBS, &tombs), (KEYS, &keys)] {
            if let Some(raw) = raw {
                set_aside(self.dir, self.shard, name, raw, self.seal)?;
                names.push(name);
            }
        }
        if names.is_empty() {
            return Ok(());
        }
        // The marker is durable before a clean file replaces the damaged one, so a crash in
        // between cannot hide the loss.
        let marker = self.dir.join(INSTALL_PENDING_STATE_FILE);
        if lost && !alone && !marker.try_exists()? {
            let text = format!("target_index={}\n{LOST_RECORDS}", self.applied);
            atomic_write_file(&marker, text.as_bytes())?;
        }
        if let Some(set) = &scope {
            persist_owned_traces(&self.dir.join(TOMBS), self.shard, set, self.read)?;
        }
        if let Some(set) = &owned {
            persist_owned_traces(&self.dir.join(TRACES), self.shard, set, self.read)?;
        }
        if let Some(set) = &owned_keys {
            persist_owned_keys(&self.dir.join(KEYS), self.shard, set, self.read)?;
        }
        eprintln!(
            "[trajectdb][multi-raft][shard={}][node={}] repaired damaged {}; the old bytes are kept in {}/*{COPY_SUFFIX}{}",
            self.shard,
            self.node_id,
            names.join(", "),
            self.dir.display(),
            match (lost, alone) {
                (false, _) => "",
                (true, false) => "; some records are lost, so this replica waits for a leader snapshot",
                (true, true) => "; some records are lost and no other voter holds them",
            }
        );
        Ok(())
    }

    /// Own stored traces whose records are lost. The leader may have deleted one meanwhile, and a
    /// snapshot install removes only owned traces.
    fn claim_stored(
        &self,
        scan: &Scan,
        scope: &HashSet<TraceId>,
        alone: bool,
        owned: &mut HashSet<TraceId>,
    ) -> Result<()> {
        let stored = self.db.local_span_trace_ids()?;
        for id in scope {
            if !stored.contains(id) && !self.db.export_scores_for_trace(id)?.is_empty() {
                owned.insert(*id);
            }
        }
        owned.extend(stored.into_iter().filter(|id| {
            // No install can remove rows from a single voter, so it owns all of its store. Other
            // replicas can hold rows that no snapshot carries and must not claim those.
            (alone && !self.shared)
                || scope.contains(id)
                || scan.pieces.iter().any(|piece| names(piece, id))
        }));
        Ok(())
    }

    /// The bytes of a plaintext sidecar that a strict loader would refuse.
    fn damaged(&self, name: &str, whole: fn(&[u8]) -> bool) -> Result<Option<Vec<u8>>> {
        let sealed = self.read.is_some_and(|key| key.has_master_key())
            && !self.dir.join(RAFT_TDE_MIGRATING_MARKER_FILE).try_exists()?;
        if sealed || self.dir.join(RAFT_TDE_MARKER_FILE).try_exists()? {
            return Ok(None);
        }
        let raw = match fs::read(self.dir.join(name)) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let plain = !is_aead_envelope(&raw) && !raw.starts_with(OWNED_KEYS_ENC_FRAME_MAGIC);
        Ok((plain && !whole(&raw)).then_some(raw))
    }

    /// Whether an entry above the watermark can write keys that its command does not name, such
    /// as a delete by user. A cut record is then taken as its own, and the entry runs again. At
    /// worst a key stays without an owner, which does not justify a shard that applies nothing.
    /// Snapshots order such a key by version, but they carry no deleted scores: a score that the
    /// leader deleted can then stay readable here.
    fn replays_unnamed_keys(&self) -> bool {
        self.node.log.iter().filter(|entry| entry.index > self.applied).any(|entry| {
            matches!(
                MultiRaftCmd::decode_log_entry(&entry.command),
                Ok((
                    MultiRaftCmd::DeleteByFilter { .. }
                        | MultiRaftCmd::ExecuteDdl { .. }
                        | MultiRaftCmd::ApplyLocalHttpWrite { .. }
                        | MultiRaftCmd::InsertCustomRows { .. },
                    _
                ))
            )
        })
    }

    /// Trace changes of the retained log, or `None` when an applied entry cannot be read.
    fn logged(&self) -> Option<Vec<Logged>> {
        let mut log = Vec::new();
        for entry in &self.node.log {
            let read = MultiRaftCmd::decode_log_entry(&entry.command)
                .and_then(|(cmd, _)| Ok((added_traces(&cmd)?, removed_trace(&cmd))));
            match read {
                Ok((added, removed)) => log.push(Logged {
                    index: entry.index,
                    added,
                    removed,
                }),
                Err(_) if entry.index > self.applied => {}
                Err(_) => return None,
            }
        }
        Some(log)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::tests::temp_dir;
    use super::super::FAIL_STEP;
    use super::super::tests::{Replica, commit, delete_of, deliver, install, lead, span};
    use super::*;

    fn added(id: TraceId) -> String {
        format!("+{}\n", id.to_hex())
    }

    /// The first `digits` of an added record, as a short write leaves it.
    fn cut(id: TraceId, digits: usize) -> String {
        added(id)[..=digits].to_string()
    }

    fn ingest(group: &ShardRaftGroup, term: u64, ids: &[TraceId]) -> Result<()> {
        for &id in ids {
            commit(group, &MultiRaftCmd::from_spans(term, &[span(id)]))?;
            group.apply_committed()?;
        }
        Ok(())
    }

    fn copy_of(dir: &Path, name: &str) -> Result<Vec<u8>> {
        Ok(fs::read(dir.join(format!("{name}{COPY_SUFFIX}")))?)
    }

    fn assert_running(group: &ShardRaftGroup) {
        assert!(!group.is_snapshot_install_pending());
        assert!(!group.db.is_multi_raft_apply_halted());
        assert!(!group.persist_dir.join(INSTALL_PENDING_STATE_FILE).exists());
    }

    #[test]
    fn a_cut_record_below_the_watermark_comes_back_from_the_log() -> Result<()> {
        let root = temp_dir("repair_below");
        let replica = Replica::new(&root, 1);
        let g = replica.open()?;
        let term = lead(&g)?;
        let (a, b) = (TraceId::new_random(), TraceId::new_random());
        ingest(&g, term, &[a, b])?;
        let applied = g.last_applied_index();
        let dir = g.persist_dir.clone();
        drop(g);
        let both = HashSet::from([a, b]);
        for tail in [cut(b, 0), cut(b, 5), cut(b, 20), cut(b, 32), "\0\0\0".to_string()] {
            let damaged = format!("{}{tail}", added(a));
            for name in [TRACES, TOMBS] {
                fs::write(dir.join(name), &damaged)?;
            }
            let g = replica.open()?;
            assert_running(&g);
            assert_eq!(g.last_applied_index(), applied);
            assert_eq!(g.owned_traces(), both, "tail {tail:?}");
            for name in [TRACES, TOMBS] {
                assert_eq!(copy_of(&dir, name)?, damaged.as_bytes());
                assert_eq!(load_owned_traces(&dir.join(name), 0, None)?, Some(both.clone()));
            }
        }
        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn a_cut_record_above_the_watermark_is_written_by_the_replay() -> Result<()> {
        let root = temp_dir("repair_above");
        let replica = Replica::new(&root, 1);
        let g = replica.open()?;
        let term = lead(&g)?;
        let (a, b) = (TraceId::new_random(), TraceId::new_random());
        ingest(&g, term, &[a])?;
        let at = commit(&g, &MultiRaftCmd::from_spans(term, &[span(b)]))?;
        let dir = g.persist_dir.clone();
        drop(g);
        fs::write(dir.join(TRACES), format!("{}{}", added(a), cut(b, 11)))?;
        let g = replica.open()?;
        assert_running(&g);
        assert_eq!(g.owned_traces(), HashSet::from([a]));
        assert_eq!(fs::read_to_string(dir.join(TRACES))?, format!("{}\n", a.to_hex()));
        g.runtime.lock().unwrap().node.commit_index = at;
        g.apply_committed()?;
        assert_eq!(g.last_applied_index(), at);
        let both = HashSet::from([a, b]);
        assert_eq!(g.owned_traces(), both);
        assert_eq!(load_owned_traces(&dir.join(TRACES), 0, None)?, Some(both));
        drop(g);
        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn joined_records_are_recovered_without_a_snapshot() -> Result<()> {
        let root = temp_dir("repair_joined");
        let replica = Replica::new(&root, 1);
        let g = replica.open()?;
        let term = lead(&g)?;
        let ids = [TraceId::new_random(), TraceId::new_random(), TraceId::new_random()];
        let [a, b, c] = ids;
        ingest(&g, term, &ids)?;
        let dir = g.persist_dir.clone();
        drop(g);
        // The log still holds the entry of the cut record.
        fs::write(dir.join(TRACES), format!("{}{}{}", added(a), cut(b, 12), added(c)))?;
        let g = replica.open()?;
        assert_running(&g);
        assert_eq!(g.owned_traces(), HashSet::from(ids));
        lead(&g)?;
        g.force_compact_snapshot()?;
        drop(g);
        // The log is gone, but the pass ran again and wrote the record a second time.
        let repeated = format!("{}{}{}{}", added(a), cut(b, 12), added(b), added(c));
        fs::write(dir.join(TRACES), repeated)?;
        let g = replica.open()?;
        assert_running(&g);
        assert_eq!(g.owned_traces(), HashSet::from(ids));
        drop(g);
        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn a_cut_record_counts_as_repeated_only_by_its_next_change() {
        let (a, b) = (TraceId::new_random(), TraceId::new_random());
        let removed = format!("-{}\n", a.to_hex());
        let again = format!("{}{}{}", cut(a, 12), added(a), removed);
        assert!(Scan::new(again.as_bytes()).recovered(&[]));
        // A retry in the same process skips the record, so the next change is the removal.
        let skipped = format!("{}{}{}{}", cut(a, 12), added(b), removed, added(a));
        let scan = Scan::new(skipped.as_bytes());
        assert_eq!(scan.traces(), HashSet::from([a, b]));
        assert!(!scan.recovered(&[]));
        // Too few digits do not identify the trace.
        let short = format!("{}{}", cut(a, 3), added(a));
        assert!(!Scan::new(short.as_bytes()).recovered(&[]));
    }

    #[test]
    fn a_lost_record_waits_for_the_leader_snapshot() -> Result<()> {
        // The lost trace is known from the deletion scope, or from the digits of its cut record.
        for scoped in [true, false] {
            let root = temp_dir("repair_lost");
            let leader = Replica::new(&root, 1).open()?;
            let term = lead(&leader)?;
            let (a, b, c) = (TraceId::new_random(), TraceId::new_random(), TraceId::new_random());
            ingest(&leader, term, &[a, b])?;
            let replica = Replica::new(&root, 2);
            let follower = replica.open()?;
            deliver(&leader, &follower)?;
            follower.apply_committed()?;
            // Compaction removes the log entries that could name the lost record.
            let applied = follower.force_compact_snapshot()?;
            let dir = follower.persist_dir.clone();
            // The store also holds a trace that this shard never owned.
            let other = TraceId::new_random();
            follower.db.ingest_spans(vec![span(other)])?;
            drop(follower);
            let damaged = if scoped {
                format!("{}not a record\n", added(a))
            } else {
                fs::write(dir.join(TOMBS), added(a))?;
                format!("{}{}\n", added(a), cut(b, 12))
            };
            fs::write(dir.join(TRACES), &damaged)?;
            for _ in 0..2 {
                let follower = replica.open()?;
                assert!(follower.is_snapshot_install_pending());
                assert!(follower.db.is_multi_raft_apply_halted());
                assert_eq!(follower.apply_halted_index(), Some(applied));
                assert!(follower.force_compact_snapshot().is_err());
                assert_eq!(follower.owned_traces(), HashSet::from([a, b]));
                assert_eq!(copy_of(&dir, TRACES)?, damaged.as_bytes());
            }
            let follower = replica.open()?;
            let delete = MultiRaftCmd::DeleteByFilter {
                fencing_term: term,
                trace_id: Some(b.to_hex()),
                user_id: None,
            };
            commit(&leader, &delete)?;
            ingest(&leader, term, &[c])?;
            let at = install(&leader, &follower, true)?;
            assert_running(&follower);
            assert_eq!(follower.last_applied_index(), at);
            assert_eq!(follower.owned_traces(), HashSet::from([a, c]));
            assert!(follower.db.get_trace_spans(&b)?.is_empty());
            for id in [a, c, other] {
                assert_eq!(follower.db.get_trace_spans(&id)?.len(), 1);
            }
            drop(follower);
            assert_running(&*replica.open()?);
            drop(leader);
            let _ = fs::remove_dir_all(root);
        }
        Ok(())
    }

    #[test]
    fn a_pending_install_opens_halted_with_a_damaged_file() -> Result<()> {
        let root = temp_dir("repair_pending");
        let mut first = Replica::new(&root, 1);
        first.shared = true;
        let leader = first.open()?;
        let term = lead(&leader)?;
        let (a, b) = (TraceId::new_random(), TraceId::new_random());
        ingest(&leader, term, &[a, b])?;
        let traces = format!("{}{}", added(a), cut(b, 12));
        for (name, damaged) in [
            (TRACES, traces.as_str()),
            (TOMBS, traces.as_str()),
            (KEYS, "\"7:a\"\nnot_json\n"),
            (PENDING, "OW1 0 1"),
        ] {
            // An empty replica whose first install stopped while it wrote the file.
            let mut replica = Replica::new(&root.join(name), 2);
            replica.shared = true;
            let dir = replica.open()?.persist_dir.clone();
            persist_install_pending(&dir.join(INSTALL_PENDING_STATE_FILE), 1)?;
            fs::write(dir.join(name), damaged)?;
            let follower = replica.open()?;
            assert!(follower.is_snapshot_install_pending(), "{name}");
            assert_eq!(follower.apply_halted_index(), Some(1));
            assert!(follower.apply_committed().is_err());
            assert_eq!(copy_of(&dir, name)?, damaged.as_bytes());
            let at = install(&leader, &follower, true)?;
            assert_running(&follower);
            assert_eq!(follower.last_applied_index(), at);
            assert_eq!(follower.owned_traces(), HashSet::from([a, b]));
            drop(follower);
            let follower = replica.open()?;
            assert_running(&follower);
            for id in [a, b] {
                assert_eq!(follower.db.get_trace_spans(&id)?.len(), 1);
            }
        }
        drop(leader);
        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn a_cut_key_waits_for_the_leader_unless_the_replay_writes_it() -> Result<()> {
        let role = "15:reader_1";
        for (logged, applied) in [(false, true), (true, true), (true, false)] {
            let root = temp_dir("repair_cut_key");
            let mut replica = Replica::new(&root, 1);
            replica.shared = true;
            let g = replica.open()?;
            let term = lead(&g)?;
            let mut at = g.last_applied_index();
            if logged {
                let sql = "CREATE ROLE reader_1".to_string();
                at = commit(&g, &MultiRaftCmd::execute_ddl(term, sql, None))?;
            }
            if applied {
                g.apply_committed()?;
                assert_eq!(g.runtime.lock().unwrap().owned_keys.contains(role), logged);
            }
            let dir = g.persist_dir.clone();
            drop(g);
            fs::write(dir.join(KEYS), "\"7:a\"\n+\"15:read")?;
            let g = replica.open()?;
            assert_eq!(g.is_snapshot_install_pending(), applied);
            {
                let rt = g.runtime.lock().unwrap();
                assert!(rt.owned_keys.contains("7:a"));
                assert_eq!(rt.owned_keys.contains(role), logged && applied);
            }
            if !applied {
                g.runtime.lock().unwrap().node.commit_index = at;
                g.apply_committed()?;
                assert_eq!(g.last_applied_index(), at);
                assert!(g.runtime.lock().unwrap().owned_keys.contains(role));
                let saved = load_owned_keys(&dir.join(KEYS), 0, None)?.unwrap_or_default();
                assert!(saved.contains("7:a") && saved.contains(role));
            }
            drop(g);
            let _ = fs::remove_dir_all(root);
        }
        Ok(())
    }

    #[test]
    fn a_cut_key_that_the_log_does_not_name_waits_only_below_the_watermark() -> Result<()> {
        let memory = r#"{"memory_id":"m1","user_id":"u1","valid_from_ns":1,"recorded_ns":100,"content":"tea"}"#;
        for applied in [false, true] {
            for (tail, whole) in [("+\"7:m", false), ("+\"7:m1\"", true), ("\0\0\0", false)] {
                let root = temp_dir("repair_unnamed_key");
                let mut replica = Replica::new(&root, 1);
                replica.shared = true;
                let g = replica.open()?;
                let term = lead(&g)?;
                g.db.put_memory(crate::memory::MemoryRecord::from_json(&json::parse(memory)?)?)?;
                let at = commit(
                    &g,
                    &MultiRaftCmd::DeleteByFilter {
                        fencing_term: term,
                        trace_id: None,
                        user_id: Some("u1".into()),
                    },
                )?;
                // The delete stores its result in both cases. Only the watermark tells whether it
                // runs again.
                if applied {
                    g.apply_committed()?;
                } else {
                    FAIL_STEP.set(4);
                    assert!(g.apply_committed().is_err());
                }
                assert!(g.db.recall_memories("tea", Some("u1"), None, 10)?.is_empty());
                let dir = g.persist_dir.clone();
                drop(g);
                fs::write(dir.join(KEYS), format!("\"7:a\"\n{tail}"))?;
                let g = replica.open()?;
                assert_eq!(g.is_snapshot_install_pending(), applied, "tail {tail:?}");
                let owned = || {
                    let rt = g.runtime.lock().unwrap();
                    (rt.owned_keys.contains("7:a"), rt.owned_keys.contains("7:m1"))
                };
                assert_eq!(owned(), (true, whole), "tail {tail:?}");
                if !applied {
                    g.runtime.lock().unwrap().node.commit_index = at;
                    g.apply_committed()?;
                    assert_running(&g);
                    assert_eq!(g.last_applied_index(), at);
                    assert_eq!(owned(), (true, whole));
                    assert!(g.db.recall_memories("tea", Some("u1"), None, 10)?.is_empty());
                }
                drop(g);
                let _ = fs::remove_dir_all(root);
            }
        }
        Ok(())
    }

    #[test]
    fn one_voter_can_be_released_when_every_voter_waits() -> Result<()> {
        let root = temp_dir("repair_release");
        let voters = [Replica::new(&root, 1), Replica::new(&root, 2)];
        let leader = voters[0].open()?;
        let follower = voters[1].open()?;
        let term = lead(&leader)?;
        let (a, b, c) = (TraceId::new_random(), TraceId::new_random(), TraceId::new_random());
        ingest(&leader, term, &[a, b])?;
        deliver(&leader, &follower)?;
        follower.apply_committed()?;
        let marker = |g: &ShardRaftGroup| g.persist_dir.join(INSTALL_PENDING_STATE_FILE);
        let markers = [marker(&leader), marker(&follower)];
        for group in [leader, follower] {
            group.force_compact_snapshot()?;
            let path = group.persist_dir.join(TRACES);
            drop(group);
            fs::write(path, format!("{}not a record\n", added(a)))?;
        }
        // Both voters wait, and neither can make the snapshot that the other one needs.
        for (voter, marker) in voters.iter().zip(&markers) {
            let g = voter.open()?;
            assert!(g.is_snapshot_install_pending());
            assert!(g.force_compact_snapshot().is_err());
            let text = fs::read_to_string(marker)?;
            assert!(text.lines().any(|line| line == "reason=ownership_records"), "{text}");
            assert_eq!(load_install_pending(marker), Some(g.last_applied_index()));
        }
        fs::remove_file(&markers[0])?;
        let leader = voters[0].open()?;
        assert_running(&leader);
        assert_eq!(leader.owned_traces(), HashSet::from([a, b]));
        let term = lead(&leader)?;
        ingest(&leader, term, &[c])?;
        let follower = voters[1].open()?;
        // An install that has started changes stored rows, so its marker gives no such reason.
        FAIL_STEP.set(5);
        assert!(install(&leader, &follower, true).is_err());
        assert!(!fs::read_to_string(&markers[1])?.contains("reason="));
        drop(follower);
        let follower = voters[1].open()?;
        assert!(follower.is_snapshot_install_pending());
        commit(&leader, &delete_of(term, a))?;
        leader.apply_committed()?;
        install(&leader, &follower, true)?;
        for group in [&leader, &follower] {
            assert_running(group);
            assert_eq!(group.owned_traces(), HashSet::from([b, c]));
            for (id, spans) in [(a, 0), (b, 1), (c, 1)] {
                assert_eq!(group.db.get_trace_spans(&id)?.len(), spans);
            }
        }
        drop((leader, follower));
        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn a_single_voter_keeps_running_after_a_lost_record() -> Result<()> {
        let root = temp_dir("repair_alone");
        let mut replica = Replica::new(&root, 1);
        replica.alone = true;
        let g = replica.open()?;
        let term = lead(&g)?;
        let (a, b, c) = (TraceId::new_random(), TraceId::new_random(), TraceId::new_random());
        ingest(&g, term, &[a, b])?;
        g.force_compact_snapshot()?;
        let dir = g.persist_dir.clone();
        drop(g);
        for name in [TRACES, TOMBS] {
            fs::write(dir.join(name), format!("{}not a record\n", added(a)))?;
        }
        let g = replica.open()?;
        assert_running(&g);
        // No line names the second trace any more. The store does, and it has no other owner.
        assert_eq!(g.owned_traces(), HashSet::from([a, b]));
        let term = lead(&g)?;
        ingest(&g, term, &[c])?;
        g.force_compact_snapshot()?;
        let all = HashSet::from([a, b, c]);
        assert_eq!(g.owned_traces(), all);
        drop(g);
        let g = replica.open()?;
        assert_running(&g);
        assert_eq!(g.owned_traces(), all);
        drop(g);
        let _ = fs::remove_dir_all(root);
        Ok(())
    }

    #[test]
    fn damaged_deletion_scope_waits_only_in_a_shared_store() -> Result<()> {
        for shared in [false, true] {
            let root = temp_dir("repair_scope");
            let mut replica = Replica::new(&root, 1);
            replica.shared = shared;
            let g = replica.open()?;
            let term = lead(&g)?;
            let (a, b) = (TraceId::new_random(), TraceId::new_random());
            ingest(&g, term, &[a, b])?;
            g.force_compact_snapshot()?;
            let dir = g.persist_dir.clone();
            drop(g);
            fs::write(dir.join(TOMBS), format!("not a record\n{}", added(a)))?;
            let g = replica.open()?;
            assert_eq!(g.is_snapshot_install_pending(), shared);
            let both = HashSet::from([a, b]);
            assert_eq!(g.owned_traces(), both);
            assert_eq!(load_owned_traces(&dir.join(TOMBS), 0, None)?, Some(both));
            drop(g);
            let _ = fs::remove_dir_all(root);
        }
        Ok(())
    }

    #[test]
    fn a_damaged_key_line_does_not_stop_the_shard() -> Result<()> {
        for (shared, alone) in [(true, false), (true, true), (false, false)] {
            let root = temp_dir("repair_keys");
            let mut replica = Replica::new(&root, 1);
            replica.shared = shared;
            replica.alone = alone;
            let dir = replica.open()?.persist_dir.clone();
            let damaged = "\"7:a\"\nnot_json\n+\"7:to+\"7:b\"\n";
            fs::write(dir.join(KEYS), damaged)?;
            let g = replica.open()?;
            assert_eq!(g.is_snapshot_install_pending(), shared && !alone);
            let keys = HashSet::from(["7:a".to_string(), "7:b".to_string()]);
            if shared {
                assert_eq!(g.runtime.lock().unwrap().owned_keys, keys);
            }
            assert_eq!(load_owned_keys(&dir.join(KEYS), 0, None)?, Some(keys));
            assert_eq!(copy_of(&dir, KEYS)?, damaged.as_bytes());
            drop(g);
            let _ = fs::remove_dir_all(root);
        }
        Ok(())
    }

    #[test]
    fn copies_are_sealed_and_a_changed_sealed_file_still_refuses_the_shard() -> Result<()> {
        let root = temp_dir("repair_sealed");
        let replica = Replica::new(&root, 1);
        let g = replica.open()?;
        let term = lead(&g)?;
        let (a, b) = (TraceId::new_random(), TraceId::new_random());
        ingest(&g, term, &[a, b])?;
        let dir = g.persist_dir.clone();
        drop(g);
        // The first copy is made before the shard has a key, the second one while it moves to it.
        let damaged = format!("{}{}", added(a), cut(b, 12));
        fs::write(dir.join(TOMBS), &damaged)?;
        drop(replica.open()?);
        assert_eq!(copy_of(&dir, TOMBS)?, damaged.as_bytes());
        fs::write(dir.join(TRACES), &damaged)?;
        let open = || {
            let mut cfg = replica.config()?;
            cfg.key_ring = Some(KeyRing::new(1, [29; 32]));
            cfg.migrate_legacy_plaintext_raft = true;
            cfg.preserve_downgrade = false;
            ShardRaftGroup::open(cfg)
        };
        let g = open()?;
        assert_running(&g);
        assert_eq!(g.owned_traces(), HashSet::from([a, b]));
        drop(g);
        for name in [TRACES, TOMBS] {
            assert!(is_aead_envelope(&copy_of(&dir, name)?));
            assert!(is_aead_envelope(&fs::read(dir.join(name))?));
        }
        let mut sealed = fs::read(dir.join(TRACES))?;
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        fs::write(dir.join(TRACES), &sealed)?;
        assert!(open().is_err());
        assert_eq!(fs::read(dir.join(TRACES))?, sealed);
        let _ = fs::remove_dir_all(root);
        Ok(())
    }
}
