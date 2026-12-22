//! Shared by local execution, recovery and follower WAL application. Capture
//! roots before dropping rows; re-mark from current rows under the vacuum gate.
use super::*;
use crate::storage::merkle_dag::MerkleRoots;

// Reserve one bit of the existing per-batch writer counter for the short
// publication drain. Never block a writer that already holds a read handle.
const DRAINING: usize = 1 << (usize::BITS - 1);

struct WriterDrain<'a>(&'a AtomicUsize);

impl Drop for WriterDrain<'_> {
    fn drop(&mut self) {
        self.0.fetch_and(!DRAINING, Ordering::Release);
    }
}

#[derive(Clone, Copy)]
pub(super) enum MerklePurgeTarget<'a> {
    User(&'a str),
    Trace(TraceId),
}

#[derive(Clone, Copy)]
pub(super) struct MerkleReplayPositions<'a> {
    pub(super) media_puts: &'a HashMap<String, u64>,
    pub(super) eval_latest: &'a HashMap<String, u64>,
    pub(super) cursor: u64,
}

#[derive(Clone, Copy)]
pub(super) struct MerkleExtraLinks<'a> {
    pub(super) exclusive_traces: &'a HashSet<TraceId>,
    pub(super) erased_spans: &'a HashSet<(TraceId, SpanId)>,
}

/// Plan composite `4:<lsm_key>` checkpoint tombstones matching `target` (including remote-only
/// stateless spans passed via `extra_links`). Called before logging the durable `V3\0` GDPR
/// WAL record so crash replay and followers erase the exact same checkpoints as the live leader.
pub(super) fn plan_checkpoint_tombstones(
    lsm: &EvalLsmStore,
    target: MerklePurgeTarget<'_>,
    ver: u64,
    snapshot_keys: Option<&HashSet<String>>,
    include_trace_linked: bool,
    extra_links: Option<MerkleExtraLinks<'_>>,
) -> Result<Vec<(String, u64)>> {
    let erased_spans: Option<&HashSet<(TraceId, SpanId)>> = extra_links.map(|e| e.erased_spans);
    let has_trace = matches!(target, MerklePurgeTarget::Trace(_));
    let has_spans = erased_spans.is_some_and(|s| !s.is_empty());
    if !has_trace && !has_spans {
        return Ok(Vec::new());
    }
    let erase_future_checkpoints = include_trace_linked && snapshot_keys.is_none();
    let mut out = Vec::new();
    for cp in lsm.all_checkpoints()? {
        let cp_ck = format!("4:{}", cp.lsm_key());
        if snapshot_keys.is_some_and(|keep| keep.contains(&cp_ck)) {
            continue;
        }
        let version_eligible = if erase_future_checkpoints {
            true
        } else {
            cp.created_ns <= ver
        };
        let matched = matches!(target, MerklePurgeTarget::Trace(t) if t == cp.trace_id)
            || erased_spans.is_some_and(|s| s.contains(&(cp.trace_id, cp.span_id)));
        if version_eligible && matched {
            out.push((cp_ck, ver.max(cp.created_ns.saturating_add(1))));
        }
    }
    Ok(out)
}

pub(super) fn queue_extended_blobs_for_keys(
    lsm: &EvalLsmStore,
    merkle: &mut MerkleDagStore,
    keys: &[(String, u64)],
    recovery: Option<(&HashMap<String, u64>, u64)>,
) -> Result<()> {
    let mut roots = MerkleRoots::default();
    for (key, _) in keys {
        if recovery.is_some_and(|(eval_writes, cursor)| {
            eval_writes.get(key).is_some_and(|&lsn| lsn > cursor)
        }) {
            continue;
        }
        if let Some(raw_key) = key.strip_prefix("8:") {
            if let Some(frame) = lsm.get_sensor_frame(raw_key)? {
                roots.chunks.extend(frame.modal_blob_refs.values().copied());
            }
        } else if let Some(raw_key) = key.strip_prefix("4:")
            && let Some(cp) = lsm.get_checkpoint(raw_key)?
        {
            mark_checkpoint(&mut roots, &cp);
        }
    }
    if !roots.chunks.is_empty() || !roots.heads.is_empty() {
        merkle.queue_purge(roots, &HashSet::new(), HashMap::new(), HashMap::new())?;
    }
    Ok(())
}

/// Capture and queue Merkle roots (plus media ACL revocations) for any live rows in
/// `SensorFrame`, `Checkpoint`, `MediaAsset`, or `MediaTrack` that are about to be deleted by
/// keyed snapshot import tombstones. Must run before `EvalLsmStore::apply_snapshot_keys` deletes
/// those rows so erased modal, checkpoint, and media blobs become unreadable immediately and are
/// physically reclaimed on `VACUUM`.
pub(super) fn queue_snapshot_delete_blobs<'a>(
    lsm: &EvalLsmStore,
    merkle: &mut MerkleDagStore,
    acl: &MediaAclStore,
    deleted: impl Iterator<Item = (LsmNamespace, &'a str)>,
) -> Result<()> {
    let mut roots = MerkleRoots::default();
    let mut deleted_asset_keys: HashSet<String> = HashSet::new();
    let mut removed_assets: Vec<MediaAsset> = Vec::new();
    let mut removed_tracks: Vec<MediaTrack> = Vec::new();
    for (ns, key) in deleted {
        match ns {
            LsmNamespace::SensorFrame => {
                if let Some(frame) = lsm.get_sensor_frame(key)? {
                    roots.chunks.extend(frame.modal_blob_refs.values().copied());
                }
            }
            LsmNamespace::Checkpoint => {
                if let Some(cp) = lsm.get_checkpoint(key)? {
                    mark_checkpoint(&mut roots, &cp);
                }
            }
            LsmNamespace::MediaAsset => {
                if let Some(asset) = lsm.get_media_asset(key)? {
                    roots.chunks.insert(asset.blob_hash);
                    deleted_asset_keys.insert(key.to_owned());
                    removed_assets.push(asset);
                }
            }
            LsmNamespace::MediaTrack => {
                if let Some(track) = lsm.get_media_track(key)? {
                    mark_track(&mut roots, &track);
                    removed_tracks.push(track);
                }
            }
            _ => {}
        }
    }
    if !roots.chunks.is_empty() || !roots.heads.is_empty() {
        merkle.queue_purge(roots, &HashSet::new(), HashMap::new(), HashMap::new())?;
    }
    if !removed_assets.is_empty() || !removed_tracks.is_empty() {
        let mut kept = HashSet::new();
        if !removed_assets.is_empty() {
            for asset in lsm.all_media_assets()? {
                if !deleted_asset_keys.contains(&asset.lsm_key()) {
                    kept.insert(asset.blob_hash);
                }
            }
        }
        let asset_refs: Vec<(&MediaAsset, u64)> =
            removed_assets.iter().map(|a| (a, a.timestamp_ns)).collect();
        let track_refs: Vec<&MediaTrack> = removed_tracks.iter().collect();
        acl.revoke_assets(&asset_refs, &kept, &track_refs)?;
    }
    Ok(())
}

fn attribute_manifests(span: &Span) -> impl Iterator<Item = Result<Hash256>> + '_ {
    span.attributes.values().filter_map(|value| {
        let s = value.as_str()?;
        s.strip_prefix(ATTR_CDC_STR_PREFIX)
            .or_else(|| s.strip_prefix(ATTR_CDC_JSON_PREFIX))
            .map(|hex| {
                // This also runs on the pending-references ingest path. Decode
                // canonical markers on the stack, keeping normal errors for bad input.
                let bytes = hex.trim().as_bytes();
                if bytes.len() != 64 {
                    return Hash256::from_hex(hex);
                }
                let mut out = [0; 32];
                for (byte, &[a, b]) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
                    let Some(hi) = char::from(a).to_digit(16) else { return Hash256::from_hex(hex) };
                    let Some(lo) = char::from(b).to_digit(16) else { return Hash256::from_hex(hex) };
                    *byte = ((hi << 4) | lo) as u8;
                }
                Ok(Hash256(out))
            })
    })
}

pub(super) fn span_references(sp: &Span) -> impl Iterator<Item = Hash256> + '_ {
    [sp.context_dag_head, sp.output_blob_ref, sp.tool_args_ref, sp.tool_result_ref]
        .into_iter().flatten().chain(attribute_manifests(sp).flatten())
}

fn mark_span(roots: &mut MerkleRoots, span: &Span) -> Result<()> {
    roots.heads.extend(span.context_dag_head);
    roots.chunks.extend(span.output_blob_ref);
    roots.chunks.extend(span.tool_args_ref);
    roots.chunks.extend(span.tool_result_ref);
    for hash in attribute_manifests(span) {
        roots.manifests.insert(hash?);
    }
    Ok(())
}

fn mark_track(roots: &mut MerkleRoots, track: &MediaTrack) {
    roots.chunks.extend(track.last_keyframe_hash);
    for chunk in &track.chunks {
        roots.chunks.insert(chunk.blob_hash);
        roots.chunks.extend(chunk.keyframe_hash);
    }
}

fn mark_checkpoint(roots: &mut MerkleRoots, cp: &crate::model::eval::ReplayCheckpoint) {
    roots.heads.extend(cp.context_dag_head);
    roots.chunks.extend(cp.env_state_ref);
    roots.chunks.extend(cp.scratchpad_ref);
}

fn mark_segments(roots: &mut MerkleRoots, segments: Vec<Arc<ColumnarSegment>>) -> Result<()> {
    for seg in segments {
        seg.for_each_row_group_filtered(|_| true, |batch| {
            for sp in &batch {
                mark_span(roots, sp)?;
            }
            Ok(true)
        })?;
    }
    Ok(())
}

fn mark_eval_roots_from_snapshot(
    snap: &crate::storage::eval_lsm::EvalLsmLinkedSnapshot,
    roots: &mut MerkleRoots,
) -> Result<()> {
    for asset in snap.all_media_assets()? {
        roots.chunks.insert(asset.blob_hash);
    }
    for track in snap.all_media_tracks()? {
        mark_track(roots, &track);
    }
    for cp in snap.all_checkpoints()? {
        mark_checkpoint(roots, &cp);
    }
    for frame in snap.all_sensor_frames()? {
        roots.chunks.extend(frame.modal_blob_refs.into_values());
    }
    Ok(())
}

impl DbInner {
    // A tape may be offline for the entire lifetime of a purge. Persist the
    // expanded closure before unlinking its segment, including retention offloads.
    pub(super) fn stage_tape_offload(
        &self, sid: u64, digest: Hash256, tape_path: &str, now: u64,
    ) -> Result<SegmentTierRecord> {
        let seg = self.columnar.segments.iter().find(|s| s.zonemap.segment_id == sid)
            .ok_or_else(|| DbError::NotFound(format!("missing tape segment {sid}")))?;
        let mut roots = MerkleRoots::default();
        mark_segments(&mut roots, vec![Arc::clone(seg)])?;
        self.merkle.save_tape_roots(sid, digest, roots)?;
        Ok(SegmentTierRecord {
            segment_id: sid,
            file_name: seg.path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            tier: StorageTier::ArchiveTape,
            min_start_ns: seg.zonemap.min_start_ns,
            max_start_ns: seg.zonemap.max_start_ns,
            size_bytes: seg.file_size_bytes,
            row_count: seg.zonemap.row_count,
            cold_key: self.tier_manager.records.get(&sid).and_then(|r| r.cold_key.clone()),
            tape_path: Some(tape_path.to_owned()),
            updated_ns: now,
        })
    }

    // Inventories alone are inert. Only publish records once every segment
    // has been decoded and pinned successfully.
    pub(super) fn install_tape_offloads(&mut self, staged: Vec<(SegmentTierRecord, Hash256)>) {
        if !staged.is_empty() {
            self.merkle.invalidate_visibility();
        }
        for (record, hash) in staged {
            self.tier_manager.tape_hashes.insert(record.segment_id, hash);
            self.tier_manager.records.insert(record.segment_id, record);
        }
    }

    fn mark_tapes(&self, roots: &mut MerkleRoots) -> Result<bool> {
        let mut offloaded: HashSet<_> = self.tier_manager.records.values()
            .filter(|r| r.tier == StorageTier::ArchiveTape).map(|r| r.segment_id).collect();
        if offloaded.is_empty() {
            return Ok(true);
        }
        for seg in &self.columnar.segments {
            offloaded.remove(&seg.zonemap.segment_id);
        }
        let mut complete = true;
        for sid in offloaded {
            // The offload digest identifies the segment its inventory must describe.
            complete &= match self.tier_manager.tape_hashes.get(&sid) {
                Some(digest) => self.merkle.mark_tape_roots(sid, digest, roots)?,
                None => false,
            };
        }
        Ok(complete)
    }

    pub(super) fn reference_checkpoint(&mut self, cp: &crate::model::eval::ReplayCheckpoint) {
        for hash in [cp.context_dag_head, cp.env_state_ref, cp.scratchpad_ref].into_iter().flatten() {
            self.merkle.reference_payload(&hash);
        }
    }

    pub(super) fn reference_track(&mut self, track: &MediaTrack) {
        if let Some(hash) = track.last_keyframe_hash {
            self.merkle.reference_payload(&hash);
        }
        for chunk in &track.chunks {
            self.merkle.reference_payload(&chunk.blob_hash);
            if let Some(hash) = chunk.keyframe_hash {
                self.merkle.reference_payload(&hash);
            }
        }
    }

    pub(super) fn reference_span(&mut self, sp: &Span) {
        for h in span_references(sp) {
            self.merkle.reference_payload(&h);
        }
    }

    pub(super) fn wal_payload_erased(&self, sp: &Span) -> bool {
        self.merkle.has_erased_payloads()
            && span_references(sp).any(|h| self.merkle.payload_erased(&h))
    }

    fn compaction_root_erased(&self, hashes: &[[u8; 32]]) -> bool {
        self.merkle.has_erased_payloads()
            && hashes.iter().any(|&h| self.merkle.payload_erased(&Hash256(h)))
    }

    // Archived spans can also be requested after a sweep, when the pending
    // journal is gone. Never mask a storage failure for an unpurged span.
    pub(super) fn wal_purged_identity<'a>(
        &'a self, sp: &Span, lsn: u64, batch: &mut Option<std::sync::MutexGuard<'a, WalPurges>>,
    ) -> Result<Option<String>> {
        let p: &mut WalPurges = match batch {
            Some(cache) => cache,
            None => batch.insert(self.wal_purges.lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?),
        };
        // Extend the same index across follower pages. A backwards seek or a
        // gap beyond our cached tail starts a new window (archives can expire).
        if lsn < p.start || lsn > p.through {
            *p = WalPurges { start: lsn, through: lsn, ..WalPurges::default() };
        }
        while p.through < self.wal.last_lsn() {
            let entries = self.wal.read_entries_since(p.through, 5000)?;
            let Some(last) = entries.last() else {
                // read_entries_since omits flush markers from the returned pages.
                p.through = self.wal.last_lsn();
                break;
            };
            if last.lsn <= p.through {
                break;
            }
            p.through = if entries.len() < 5000 { self.wal.last_lsn() } else { last.lsn };
            for entry in entries {
                match entry.record_type {
                    WalRecordType::GdprPurgeUser => {
                        if let Some(purge) = decode_gdpr_wal_payload(&entry.payload)? {
                            p.users.insert(purge.target.to_owned(), entry.lsn);
                        }
                    }
                    WalRecordType::GdprPurgeTrace => {
                        if let Some(purge) = decode_gdpr_wal_payload(&entry.payload)? {
                            p.traces.insert(TraceId::parse_lossless(purge.target).0, entry.lsn);
                        }
                    }
                    _ => {}
                }
            }
        }
        if p.users.get(&sp.user_id).is_some_and(|&v| v > lsn)
            || p.traces.get(&sp.trace_id).is_some_and(|&v| v > lsn)
        {
            return Ok(Some(sp.user_id.clone()));
        }
        // An identity-only WAL stub omits attributes. Carry the canonical
        // decimal ID so a lagging follower can still match the later purge.
        if let crate::model::span::SpanIdentity::Integer(id) =
            crate::storage::columnar_seg::purge_identity(sp)
        {
            let user = id.to_string();
            if p.users.get(&user).is_some_and(|&v| v > lsn) {
                return Ok(Some(user));
            }
        }
        Ok(None)
    }
}

pub(super) fn visibility_changed() -> DbError {
    DbError::ResourceExhausted("payload visibility changed during scan; retry".into())
}

#[derive(Default)]
pub(super) struct WalPurges {
    start: u64,
    through: u64,
    users: HashMap<String, u64>,
    traces: HashMap<TraceId, u64>,
}

#[derive(Default)]
struct PayloadPurge {
    roots: MerkleRoots,
    traces: HashSet<TraceId>,
    deleted_heads: HashMap<TraceId, HashSet<Hash256>>,
    shared_heads: HashMap<TraceId, HashSet<Hash256>>,
    spans: HashSet<(TraceId, SpanId)>,
}

impl MerklePurgeTarget<'_> {
    fn matches(self, user: &str, trace: TraceId) -> bool {
        match self {
            Self::User(id) => user == id,
            Self::Trace(id) => trace == id,
        }
    }

    fn capture(self, columnar: &ColumnarStore, memtable: &[Arc<Span>]) -> Result<PayloadPurge> {
        let mut purge = PayloadPurge::default();
        let user = match self {
            Self::User(id) => Some(SpanUserMatch::purge(id)),
            Self::Trace(id) => {
                purge.traces.insert(id);
                None
            }
        };
        let mut visit = |sp: &Span| -> Result<()> {
            if user.is_some_and(|target| target.matches(sp))
                || matches!(self, Self::Trace(tid) if tid == sp.trace_id)
            {
                purge.traces.insert(sp.trace_id);
                purge.spans.insert((sp.trace_id, sp.span_id));
                mark_span(&mut purge.roots, sp)?;
            }
            Ok(())
        };
        for sp in memtable {
            visit(sp)?;
        }
        for seg in &columnar.segments {
            let rows = match self {
                Self::Trace(id) => seg.read_trace_spans(&id)?,
                Self::User(_) if user.is_some_and(|target| !target.may_match(seg)) => continue,
                Self::User(_) => seg.read_all_spans()?,
            };
            for sp in rows {
                visit(&sp)?;
            }
        }
        Ok(purge)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn replay(
        self,
        spans: Option<(&ColumnarStore, &[Arc<Span>])>,
        lsm: &mut EvalLsmStore,
        merkle: &mut MerkleDagStore,
        acl: &MediaAclStore,
        ver: u64,
        recovery: Option<MerkleReplayPositions<'_>>,
        snapshot_keys: Option<&HashSet<String>>,
        include_trace_linked: bool,
        extra_links: Option<MerkleExtraLinks<'_>>,
    ) -> Result<usize> {
        let mut purge = match spans {
            Some((columnar, memtable)) => self.capture(columnar, memtable)?,
            None => PayloadPurge::default(),
        };
        if let Some(extra) = extra_links {
            purge.traces.extend(extra.exclusive_traces.iter().copied());
            purge.spans.extend(extra.erased_spans.iter().copied());
        }
        let assets = lsm.media_assets_for_purge()?;
        let tracks = lsm.all_media_tracks()?;
        let mut removed = Vec::new();
        let mut kept = HashSet::new();
        for (a, version) in &assets {
            let kept_by_snapshot = snapshot_keys.is_some_and(|keep| {
                keep.contains(&format!("10:{}", a.lsm_key()))
            });
            if !kept_by_snapshot
                && self.matches(&a.user_id, a.trace_id)
                && !recovery.is_some_and(|r| {
                    !r.media_puts.is_empty()
                        && r.media_puts
                            .get(&MediaAclStore::asset_key(a))
                            .is_some_and(|&lsn| lsn > r.cursor)
                })
            {
                purge.roots.chunks.insert(a.blob_hash);
                removed.push((a, ver.max(*version).max(a.timestamp_ns)));
            } else {
                kept.insert(a.blob_hash);
            }
        }
        let tracks: Vec<_> = tracks
            .iter()
            .filter(|t| {
                self.matches(&t.user_id, t.trace_id)
                    && !snapshot_keys.is_some_and(|keep| {
                        keep.contains(&format!("20:{}", t.lsm_key()))
                    })
            })
            .collect();
        for track in &tracks {
            mark_track(&mut purge.roots, track);
        }
        if include_trace_linked {
            let frames: Vec<_> = lsm
                .all_sensor_frames()?
                .into_iter()
                .filter(|f| !f.modal_blob_refs.is_empty())
                .collect();
            if !frames.is_empty() {
                let exclusive_traces: HashSet<TraceId> = match self {
                    Self::Trace(_) => purge.traces.clone(),
                    Self::User(uid) => {
                        if let Some(extra) = extra_links {
                            extra.exclusive_traces.clone()
                        } else {
                            let mut shared = HashSet::new();
                            if let Some((columnar, memtable)) = spans {
                                let target = SpanUserMatch::purge(uid);
                                for sp in memtable {
                                    if purge.traces.contains(&sp.trace_id)
                                        && !target.matches(sp)
                                        && !span_is_deleted(sp)
                                    {
                                        shared.insert(sp.trace_id);
                                    }
                                }
                                for seg in &columnar.segments {
                                    if purge.traces.iter().any(|t| seg.zonemap.may_match_trace(t)) {
                                        for sp in seg.read_all_spans()? {
                                            if purge.traces.contains(&sp.trace_id)
                                                && !target.matches(&sp)
                                                && !span_is_deleted(&sp)
                                            {
                                                shared.insert(sp.trace_id);
                                            }
                                        }
                                    }
                                }
                            }
                            purge
                                .traces
                                .iter()
                                .copied()
                                .filter(|t| !shared.contains(t))
                                .collect()
                        }
                    }
                };
                for frame in &frames {
                    let frame_ck = format!("8:{}", frame.lsm_key());
                    let kept_by_snapshot =
                        snapshot_keys.is_some_and(|keep| keep.contains(&frame_ck));
                    let written_after = recovery.is_some_and(|r| {
                        r.eval_latest.get(&frame_ck).is_some_and(|&lsn| lsn > r.cursor)
                    });
                    let matches_frame = match self {
                        Self::Trace(tid) => !tid.is_zero() && frame.trace_id == tid,
                        Self::User(uid) => {
                            if let Some(owner) =
                                frame.attributes.get("user_id").and_then(JsonValue::as_str)
                                && !owner.is_empty()
                            {
                                owner == uid
                            } else {
                                !frame.trace_id.is_zero()
                                    && exclusive_traces.contains(&frame.trace_id)
                            }
                        }
                    };
                    if !kept_by_snapshot && !written_after && matches_frame {
                        purge
                            .roots
                            .chunks
                            .extend(frame.modal_blob_refs.values().copied());
                    }
                }
            }
        }
        let mut checkpoints = Vec::new();
        if !purge.traces.is_empty() || !purge.spans.is_empty() {
            let erase_future_checkpoints = include_trace_linked && snapshot_keys.is_none();
            for cp in lsm.all_checkpoints()? {
                let cp_ck = format!("4:{}", cp.lsm_key());
                let kept_by_snapshot = snapshot_keys.is_some_and(|keep| keep.contains(&cp_ck));
                if kept_by_snapshot {
                    continue;
                }
                let written_after = recovery.is_some_and(|r| {
                    r.eval_latest.get(&cp_ck).is_some_and(|&lsn| lsn > r.cursor)
                });
                let version_eligible = if erase_future_checkpoints {
                    !written_after
                } else {
                    cp.created_ns <= ver
                };
                if version_eligible
                    && (matches!(self, Self::Trace(t) if t == cp.trace_id)
                        || purge.spans.contains(&(cp.trace_id, cp.span_id)))
                {
                    mark_checkpoint(&mut purge.roots, &cp);
                    checkpoints.push((cp.lsm_key(), ver.max(cp.created_ns.saturating_add(1))));
                }
            }
        }
        // Attribute interning never grants a blob ACL. An existing grant on
        // the same manifest identifies an independent pre-registry upload.
        for hash in &purge.roots.manifests {
            if acl.has_entry(&hash.to_hex()) {
                merkle.pin_standalone(*hash)?;
            }
        }
        if let Self::User(uid) = self
            && let Some((columnar, memtable)) = spans
        {
            // Only inspect affected traces with recorded compactions. A trace
            // can contain spans for more than one user, including in other segments.
            let targets = merkle.compaction_targets(Some(&purge.traces))?;
            if !targets.is_empty() {
                let target = SpanUserMatch::purge(uid);
                let mut retain = |sp: &Span| {
                    if targets.contains(&sp.trace_id) {
                        let heads = if target.matches(sp) {
                            &mut purge.deleted_heads
                        } else {
                            &mut purge.shared_heads
                        };
                        heads.entry(sp.trace_id).or_default().extend(sp.context_dag_head);
                    }
                };
                for sp in memtable {
                    retain(sp);
                }
                for seg in &columnar.segments {
                    if targets.iter().any(|t| seg.zonemap.may_match_trace(t)) {
                        for sp in seg.read_all_spans()? {
                            retain(&sp);
                        }
                    }
                }
            }
        }
        // Chunks the user pushed through edge sync. Journal them with the purge
        // first, then drop the user's records, so a crash in between leaves them
        // protected and the WAL replay of this purge finishes the erasure. A
        // replay only drops records written before the purge's own LSN.
        let edge_owner = match self {
            Self::User(uid) => Some(MerkleDagStore::edge_owner_digest(uid)),
            Self::Trace(_) => None,
        };
        let edge_before = recovery.map(|r| r.cursor);
        if let Some(owner) = &edge_owner {
            purge.roots.chunks.extend(merkle.edge_owner_hashes(owner, edge_before));
        }
        merkle.queue_purge(
            purge.roots,
            &purge.traces,
            purge.deleted_heads,
            purge.shared_heads,
        )?;
        if let Some(owner) = &edge_owner {
            merkle.release_edge_owner(owner, edge_before)?;
        }
        // Revoke before losing the last mapping from an asset key to its hash.
        // Media assets and media tracks themselves are tombstoned by `eval_lsm.apply_purge` /
        // `replay_purge` using the V3 per-key erasure versions.
        acl.revoke_assets(&removed, &kept, &tracks)?;
        for (key, cp_ver) in &checkpoints {
            lsm.delete_checkpoint(key, *cp_ver)?;
        }
        // The span-to-user mapping is lost once the deletion vector commits.
        // Persist its checkpoint tombstones first, also during forward replay.
        if !checkpoints.is_empty() {
            lsm.flush()?;
        }
        Ok(checkpoints.len())
    }
}

#[derive(Default)]
pub(super) struct RemoteUserLinks {
    pub(super) exclusive_traces: HashSet<TraceId>,
    pub(super) other_user_traces: HashSet<TraceId>,
    pub(super) erased_spans: HashSet<(TraceId, SpanId)>,
    pub(super) other_user_spans: HashSet<(TraceId, SpanId)>,
}

impl TrajectDb {
    /// Read-only scan of remote stateless S3 segments to resolve the erased user's exclusive
    /// traces and `(trace_id, span_id)` pairs BEFORE planning or writing the atomic GDPR WAL
    /// batch (so planning or WAL failures never leave remote S3 spans mutated).
    pub(super) fn scan_remote_user_links(&self, uid: &str) -> Result<RemoteUserLinks> {
        let Some(s3) = &self.stateless_s3 else {
            return Ok(RemoteUserLinks::default());
        };
        let target = SpanUserMatch::purge(uid);
        let mut matching_traces: HashSet<TraceId> = HashSet::new();
        let mut other_user_traces: HashSet<TraceId> = HashSet::new();
        let mut erased_spans: HashSet<(TraceId, SpanId)> = HashSet::new();
        let mut other_user_spans: HashSet<(TraceId, SpanId)> = HashSet::new();
        s3.scan_all_spans_read_only(|sp| {
            let erase = target.matches(sp);
            if !sp.trace_id.is_zero() {
                if erase {
                    matching_traces.insert(sp.trace_id);
                    if !sp.span_id.is_zero() {
                        erased_spans.insert((sp.trace_id, sp.span_id));
                    }
                } else if !span_is_deleted(sp) {
                    other_user_traces.insert(sp.trace_id);
                    if !sp.span_id.is_zero() {
                        other_user_spans.insert((sp.trace_id, sp.span_id));
                    }
                }
            }
            Ok(())
        })?;
        let exclusive_traces: HashSet<TraceId> = matching_traces
            .difference(&other_user_traces)
            .copied()
            .collect();
        erased_spans.retain(|k| !other_user_spans.contains(k));
        Ok(RemoteUserLinks {
            exclusive_traces,
            other_user_traces,
            erased_spans,
            other_user_spans,
        })
    }

    pub(super) fn begin_user_erasure(
        &self,
        db: &mut DbInner,
        uid: &str,
        mut wan_targets: Option<&mut Vec<crate::cluster::geo_replication::WanSpanDeleteTarget>>,
    ) -> Result<usize> {
        let target = SpanUserMatch::purge(uid);
        let Some(s3) = &self.stateless_s3 else {
            return self.begin_span_erasure(db, |sp| Ok(target.matches(sp)));
        };
        // In stateless mode the local columnar store never sees the spans.
        // Use the manifest deletion scan itself to associate compaction heads
        // with users, including prefixes and surviving users of a mixed trace.
        // Unlike SQL DELETE, this scan also visits superseded revisions and
        // tombstones, so a user present only in hidden rows is still erased.
        let targets = db.merkle.compaction_targets(None)?;
        let wan_oidc_col = wan_targets
            .as_ref()
            .and_then(|_| self.configured_oidc_tenant_col());
        let mut purge = PayloadPurge::default();
        let count = s3.delete_spans_matching(
            |sp| {
                let erase = target.matches(sp);
                if erase
                    && let Some(out) = wan_targets.as_deref_mut()
                    && let Some(t) =
                        crate::cluster::geo_replication::WanSpanDeleteTarget::from_span_with_oidc(
                            sp,
                            wan_oidc_col.as_deref(),
                        )
                {
                    out.push(t);
                }
                if targets.contains(&sp.trace_id) {
                    let refs = if erase {
                        purge.traces.insert(sp.trace_id);
                        &mut purge.deleted_heads
                    } else {
                        &mut purge.shared_heads
                    };
                    let heads = refs.entry(sp.trace_id).or_default();
                    heads.extend(sp.context_dag_head);
                    heads.extend(crate::storage::merkle_dag::DagNode::inline_heads(
                        &sp.input_messages,
                    ));
                }
                Ok(erase)
            },
            || self.begin_span_view_rebuild(db),
        )?;
        if !purge.traces.is_empty() {
            db.merkle.queue_purge(
                purge.roots,
                &purge.traces,
                purge.deleted_heads,
                purge.shared_heads,
            )?;
        }
        Ok(count)
    }

    pub(super) fn enter_ingest_batch(&self) -> Result<usize> {
        loop {
            let previous = self.active_ingest_writers.fetch_add(1, Ordering::Acquire);
            if previous & DRAINING == 0 {
                return Ok(previous + 1);
            }
            self.active_ingest_writers.fetch_sub(1, Ordering::Release);
            drop(self.repack_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?);
            self.ensure_writable()?;
        }
    }

    // Scan at most once per request. A newer purge can invalidate the result;
    // never serve the stale snapshot or spin re-reading remote segments.
    pub(super) fn refresh_visibility(
        &self, db: std::sync::RwLockReadGuard<'_, DbInner>,
    ) -> Result<std::sync::RwLockWriteGuard<'_, DbInner>> {
        let pending = db.merkle.pending_references().ok_or_else(visibility_changed)?;
        let revision = db.merkle.visibility_revision();
        let handle = db.merkle.read_handle();
        let segments = db.columnar.snapshot_segments();
        let spans = db.snapshot_all_memtable();
        let eval_snap = db.eval_lsm.snapshot_linked_text_reader();
        let mut roots = MerkleRoots::default();
        db.mark_tapes(&mut roots)?;
        db.merkle.mark_store_roots(&mut roots)?;
        drop(db);
        mark_eval_roots_from_snapshot(&eval_snap, &mut roots)?;
        for sp in spans {
            mark_span(&mut roots, &sp)?;
        }
        mark_segments(&mut roots, segments)?;
        let live = roots.expand_with(&handle)?;
        let shared = pending.intersection(&live).copied().collect();
        drop(live);
        let mut db = self.inner.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.merkle.install_visibility(&handle, revision, shared);
        Ok(db)
    }

    pub(super) fn payload_reader(
        &self, relevant: impl Fn(&MerkleDagStore) -> bool,
    ) -> Result<std::sync::RwLockReadGuard<'_, DbInner>> {
        let db = self.inner.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !db.merkle.needs_visibility() || !relevant(&db.merkle) {
            return Ok(db);
        }
        drop(self.refresh_visibility(db)?);
        let db = self.inner.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if db.merkle.needs_visibility() && relevant(&db.merkle) {
            return Err(visibility_changed());
        }
        Ok(db)
    }

    // Check and append under the same write guard. Only release it for a
    // candidate requiring a scan, then keep the installation guard through append.
    pub(super) fn compaction_writer(
        &self, hashes: &[[u8; 32]],
    ) -> Result<std::sync::RwLockWriteGuard<'_, DbInner>> {
        let mut db = self.inner.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if db.merkle.needs_visibility() && db.compaction_root_erased(hashes) {
            drop(db);
            let reader = self.inner.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db = if reader.merkle.needs_visibility() && reader.compaction_root_erased(hashes) {
                self.refresh_visibility(reader)?
            } else {
                drop(reader);
                self.inner.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?
            };
        }
        // TRA-19: the caller's writability check ran before this lock. A failed tape restore or
        // repack publish latches `forced_read_only` under this lock, so re-check on the guard
        // that the compaction-log append will actually use.
        self.ensure_writable()?;
        if db.compaction_root_erased(hashes) {
            if db.merkle.needs_visibility() {
                return Err(visibility_changed());
            }
            return Err(DbError::NotFound("context not found".into()));
        }
        Ok(db)
    }

    pub(super) fn purge_payloads(
        &self,
        db: &mut DbInner,
        target: MerklePurgeTarget<'_>,
        ver: u64,
        include_trace_linked: bool,
        extra_links: Option<MerkleExtraLinks<'_>>,
    ) -> Result<usize> {
        self.purge_payloads_except(db, target, ver, None, include_trace_linked, extra_links)
    }

    pub(super) fn purge_payloads_except(
        &self,
        db: &mut DbInner,
        target: MerklePurgeTarget<'_>,
        ver: u64,
        snapshot_keys: Option<&HashSet<String>>,
        include_trace_linked: bool,
        extra_links: Option<MerkleExtraLinks<'_>>,
    ) -> Result<usize> {
        db.wal.sync()?;
        let memtable = match target {
            MerklePurgeTarget::Trace(id) => db.span_memtable.spans_for_trace(&id),
            MerklePurgeTarget::User(_) => db.snapshot_all_memtable(),
        };
        let count = target.replay(
            Some((&db.columnar, memtable.as_slice())),
            &mut db.eval_lsm,
            &mut db.merkle,
            &self.media_acl,
            ver,
            None,
            snapshot_keys,
            include_trace_linked,
            extra_links,
        )?;
        self.dag_node_owners.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?.clear();
        self.dag_node_owners_hydrated.store(false, Ordering::Release);
        Ok(count)
    }

    fn reclaim_blocker(&self, db: &DbInner) -> Option<&'static str> {
        if self.merges_paused() {
            Some("paused")
        } else if db.columnar.has_pending_cold() || db.eval_lsm.has_pending_remote_ssts() {
            Some("deferred_detached")
        } else if self.branches.branch_count() != 0 {
            Some("deferred_branch")
        } else if db.merkle.read_handle().has_remote_store() {
            // These immutable packs are shared across writers, outside the
            // segment manifest CAS. Local roots cannot authorize their deletion.
            Some("deferred_remote")
        } else {
            None
        }
    }

    pub(super) fn reclaim_payloads(&self) -> Result<&'static str> {
        let _repack = self.repack_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (plan, mut roots, memtable_spans, eval_snap, segments) = {
            let _publish = self.s3_publish_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let (_gate, mut db) = self.quiesce_bg_flush_and_lock_write()?;
            // TRA-19: VACUUM's writability check ran before this lock; every latch setter runs
            // under it, so re-check before `prepare_repack` syncs through the store's handles.
            self.ensure_writable()?;
            if !db.merkle.purge_pending() {
                return Ok("not_needed");
            }
            if let Some(reason) = self.reclaim_blocker(&db) {
                return Ok(reason);
            }
            let mut roots = MerkleRoots::default();
            if !db.mark_tapes(&mut roots)? {
                // An absent legacy segment might be superseded, not offloaded.
                // Never infer that its payloads are disposable or restore its rows.
                return Ok("deferred_tape");
            }
            let memtable_spans = db.snapshot_all_memtable();
            let eval_snap = db.eval_lsm.snapshot_linked_text_reader();
            let segments = db.columnar.snapshot_segments();
            let plan = db.merkle.prepare_repack(&mut roots)?;
            (plan, roots, memtable_spans, eval_snap, segments)
        };
        // Test barrier once the inputs are captured and every lock is released.
        #[cfg(test)]
        self.pause_maintenance("reclaim");
        // No DB, publication, or memtable lock during eval-LSM, memtable, segment scans, or repack staging/build.
        let build_res = (|| -> Result<()> {
            for sp in &memtable_spans {
                mark_span(&mut roots, sp)?;
            }
            mark_eval_roots_from_snapshot(&eval_snap, &mut roots)?;
            mark_segments(&mut roots, segments)?;
            plan.build(roots)
        })();
        if let Err(e) = build_res {
            // Preserve the original error even if cleanup must wait for recovery.
            let _ = plan.discard();
            return Err(e);
        }
        self.active_ingest_writers.fetch_or(DRAINING, Ordering::AcqRel);
        let _drain = WriterDrain(&self.active_ingest_writers);
        for attempt in 0..=10 {
            let publish = self.s3_publish_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            // Local scrubs read pack files by path, not through a
            // MerkleReadHandle. Treat them like other readers: bounded retries,
            // then defer. Never wait for one while holding the publication
            // lock, the flush gate or the DB lock.
            let publication = match self.merkle_generation.try_write() {
                Ok(guard) => Some(guard),
                Err(std::sync::TryLockError::WouldBlock) => None,
                Err(std::sync::TryLockError::Poisoned(e)) => {
                    let err = DbError::LockPoisoned(e.to_string());
                    // Preserve the lock error even if cleanup must wait for recovery.
                    let _ = plan.discard();
                    return Err(err);
                }
            };
            let (_gate, mut db) = self.quiesce_bg_flush_and_lock_write()?;
            // TRA-19: the read-only latch can be set while the repack is built off-lock (failed
            // tape restore, failed TDE transition). Never swap `chunks/` for a latched store.
            if let Err(e) = self.ensure_writable() {
                // Preserve the latch error even if cleanup must wait for recovery.
                let _ = plan.discard();
                return Err(e);
            }
            if self.reclaim_blocker(&db).is_some() || !db.merkle.repack_current(&plan)? {
                plan.discard()?;
                return Ok("deferred_changed");
            }
            // An off-lock writer may have already deduplicated against this
            // generation; readers may still use offsets into its pack files.
            if publication.is_some()
                && self.active_ingest_writers.load(Ordering::Acquire) == DRAINING
                && !db.merkle.repack_readers_active()
            {
                let result = db.merkle.publish_repack(plan, &self.forced_read_only);
                let handle = db.merkle.read_handle();
                db.columnar.set_merkle_handle(handle);
                result?;
                return Ok("reclaimed_local");
            }
            drop(db);
            drop(_gate);
            drop(publication);
            drop(publish);
            if attempt < 10 {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        plan.discard()?;
        Ok("deferred_busy")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_wal_pages_and_validated_compactions_do_not_rescan() {
        let dir = std::env::temp_dir().join(format!("payload_pages_{}", SpanId::new_random()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let span = |trace_id, user: &str| Span {
            trace_id,
            span_id: SpanId::new_random(),
            user_id: user.into(),
            input_messages: vec![ChatMessage::new("system", "shared prefix")],
            output_text: format!("{user} only"),
            ..Span::default()
        };
        let bob = TraceId::new_random();
        let alice = TraceId::new_random();
        db.ingest_span(span(alice, "alice")).unwrap();
        let output = db.get_trace_spans(&alice).unwrap()[0].output_blob_ref.unwrap();
        let before_bob = db.wal_last_lsn();
        db.ingest_span(span(bob, "bob")).unwrap();
        let head = db.get_trace_spans(&bob).unwrap()[0].context_dag_head.unwrap();
        db.delete_user_data("alice").unwrap();
        let after_purge = db.wal_last_lsn();
        db.ingest_span(Span {
            trace_id: TraceId::new_random(), span_id: SpanId::new_random(),
            output_text: "unrelated".into(), ..Span::default()
        }).unwrap();
        let needs_scan = || db.inner.read().unwrap().merkle.needs_visibility();
        assert!(needs_scan());
        assert!(db.wal_entries_since(db.wal_last_lsn(), 1).unwrap().is_empty());
        assert_eq!(db.wal_entries_since(after_purge, 1).unwrap().len(), 1);
        assert!(needs_scan());
        let page = db.wal_entries_since(before_bob, 1).unwrap();
        assert_eq!(page.len(), 1);
        assert!(String::from_utf8_lossy(&page[0].payload).contains("shared prefix"));
        assert!(!needs_scan());

        let trace = bob.to_hex();
        let plan = db.inner.write().unwrap().merkle.prepare_repack(&mut MerkleRoots::default()).unwrap();
        for _ in 0..2 {
            db.record_compaction_trace_head(&trace, "default", head.0).unwrap();
            assert!(!needs_scan());
        }
        assert!(!db.inner.read().unwrap().merkle.repack_current(&plan).unwrap());
        plan.discard().unwrap();
        db.inner.write().unwrap().merkle.invalidate_visibility();
        db.record_compaction_edge(CompactionEdge::new(
            trace.clone(), "default", 1, head.0, vec![head.0], [5; 32], None,
            10, 2, 1, "summary", BTreeMap::new(),
        )).unwrap();
        assert!(!needs_scan());
        db.record_compaction_trace_head(&trace, "default", [5; 32]).unwrap();
        assert!(needs_scan());
        assert_eq!(db.reconstruct_messages(head).unwrap()[0].content, "shared prefix");

        // A committed dedup hit stays visible without another scan even
        // though the full journal still contains this address.
        assert!(db.read_multimodal_blob(output).is_err());
        for _ in 0..2 {
            db.ingest_span(Span {
                trace_id: TraceId::new_random(), span_id: SpanId::new_random(),
                user_id: "bob".into(), output_text: "alice only".into(), ..Span::default()
            }).unwrap();
            db.inner.write().unwrap().merkle.invalidate_visibility();
            assert!(db.inner.read().unwrap().merkle.pending_references().unwrap().contains(&output));
            assert_eq!(db.read_multimodal_blob(output).unwrap(), b"alice only");
            assert!(needs_scan());
        }
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }
}
