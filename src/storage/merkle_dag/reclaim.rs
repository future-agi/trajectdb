//! Reference-aware reclamation. Only addresses reached from purged records are
//! candidates: an older store can contain independently uploaded blobs which
//! have never had a span, media row or ACL. Recheck liveness at sweep time.

use super::*;
use crate::storage::custom_tables::atomic_write_bytes;

const PENDING: &str = "purge.pending";
const STANDALONE: &str = "standalone.refs";
const REPACKED: &str = "repacked";

fn known_chunk_file(name: &str) -> bool {
    matches!(name, "dag_nodes.log" | "compaction_edges.log" | PENDING | STANDALONE | REPACKED)
        || name.strip_prefix("pack_").and_then(|s| s.split_once('.'))
            .is_some_and(|(id, ext)| id.parse::<u32>().is_ok() && matches!(ext, "pak" | "idx" | "idx.tmp"))
}

#[derive(Default)]
pub(super) struct ReclaimState {
    pending: Arc<HashSet<Hash256>>,
    // Direct references committed since capture take precedence over a lazy
    // snapshot. Installing a snapshot never rolls back a concurrent dedup hit.
    erased: HashSet<Hash256>,
    shared: Option<HashSet<Hash256>>,
    revision: u64,
    standalone: HashSet<Hash256>,
    new_pins: Vec<u8>,
}

fn read_hashes(path: &Path) -> Result<HashSet<Hash256>> {
    if !path.try_exists()? {
        return Ok(HashSet::new());
    }
    decode_hashes(path, &fs::read(path)?)
}

// Only the standalone pin log is append-only, so only it can end in a torn,
// uncommitted record. Validate the whole preceding prefix, then drop a short
// final record or a final record with a failed checksum. Only a writer
// truncates the file: a read-only opener can race a live append and ignores
// the same tail. The purge journal (atomic replacement) and tape inventories
// stay strict.
fn read_pins(path: &Path, repair: bool) -> Result<HashSet<Hash256>> {
    if !path.try_exists()? {
        return Ok(HashSet::new());
    }
    let bytes = fs::read(path)?;
    let (records, remainder) = bytes.as_chunks::<36>();
    let mut end = bytes.len() - remainder.len();
    if remainder.is_empty()
        && let Some(last) = records.last()
        && crc32c(&last[..32]).to_le_bytes() != last[32..]
    {
        end -= 36;
    }
    let pins = decode_hashes(path, &bytes[..end])?;
    if repair && end != bytes.len() {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(end as u64)?;
        file.sync_data()?;
    }
    Ok(pins)
}

fn decode_hashes(path: &Path, bytes: &[u8]) -> Result<HashSet<Hash256>> {
    let mut hashes = HashSet::new();
    let (records, remainder) = bytes.as_chunks::<36>();
    for rec in records {
        if crc32c(&rec[..32]).to_le_bytes() != rec[32..] {
            return Err(DbError::Corruption(format!("bad reference checksum in {path:?}")));
        }
        let mut h = [0; 32];
        h.copy_from_slice(&rec[..32]);
        hashes.insert(Hash256(h));
    }
    // `read_pins` strips the pin log's torn tail before decoding.
    if !remainder.is_empty() {
        return Err(DbError::Corruption(format!("truncated references in {path:?}")));
    }
    Ok(hashes)
}

fn hash_record(h: Hash256) -> [u8; 36] {
    let mut record = [0; 36];
    record[..32].copy_from_slice(&h.0);
    record[32..].copy_from_slice(&crc32c(&h.0).to_le_bytes());
    record
}

impl ReclaimState {
    pub(super) fn load(dir: &Path, repair_pins: bool) -> Result<Self> {
        let pending = read_hashes(&dir.join(PENDING))?;
        Ok(Self {
            erased: pending.clone(),
            pending: Arc::new(pending),
            standalone: read_pins(&dir.join(STANDALONE), repair_pins)?,
            ..Self::default()
        })
    }
}

#[derive(Default)]
pub(crate) struct MerkleRoots {
    pub heads: HashSet<Hash256>,
    pub manifests: HashSet<Hash256>,
    pub chunks: HashSet<Hash256>,
}

impl MerkleRoots {
    fn compaction(&mut self, idx: &CompactionEdgeIndex, include: impl Fn(&str) -> bool) {
        for (trace, &head) in &idx.trace_heads {
            if include(trace) {
                self.heads.insert(Hash256(head));
            }
        }
        for edge in idx.edges_by_id.values().filter(|e| include(&e.trace_id)) {
            self.heads.insert(Hash256(edge.pre_compaction_head));
            self.heads.insert(Hash256(edge.summary_node_hash));
            self.heads.extend(edge.post_compaction_first_hash.map(Hash256));
            self.heads.extend(edge.compacted_turn_hashes.iter().copied().map(Hash256));
        }
    }

    fn expand(self, store: &MerkleDagStore) -> Result<HashSet<Hash256>> {
        self.expand_with(&store.read_handle())
    }

    pub(crate) fn expand_with(mut self, handle: &MerkleReadHandle) -> Result<HashSet<Hash256>> {
        let mut visited = HashSet::new();
        for head in self.heads {
            let mut next = Some(head);
            while let Some(h) = next {
                if !visited.insert(h) {
                    break;
                }
                // Compaction clients may record opaque hashes that aren't local DAG nodes.
                let Some(node) = handle.resolve_dag_node(h)? else { break };
                self.chunks.insert(h);
                self.chunks.insert(node.chunk_hash);
                next = node.parent_hash;
            }
        }
        for hash in self.manifests {
            if let Some(raw) = handle.read_blob_optional(hash)? {
                mark_manifest(&raw, &mut self.chunks)?;
                self.chunks.insert(hash);
            }
        }
        Ok(self.chunks)
    }
}

fn mark_manifest(raw: &[u8], marked: &mut HashSet<Hash256>) -> Result<()> {
    if raw.len() < 16 || !raw.starts_with(FASTCDC_MANIFEST_MAGIC) {
        return Err(DbError::Corruption("invalid FastCDC root during reclaim".into()));
    }
    let mut count = [0; 4];
    count.copy_from_slice(&raw[12..16]);
    let (hashes, remainder) = raw[16..].as_chunks::<32>();
    if !remainder.is_empty() || hashes.len() != u32::from_le_bytes(count) as usize {
        return Err(DbError::Corruption("invalid FastCDC manifest size during reclaim".into()));
    }
    for &hash in hashes {
        marked.insert(Hash256(hash));
    }
    Ok(())
}

impl MerkleDagStore {
    /// Standalone API calls have no parent row. Record the independent reference
    /// even on a dedup hit against a span or asset. Never called by span ingest.
    pub(crate) fn pin_standalone(&mut self, hash: Hash256) -> Result<()> {
        self.reference_payload(&hash);
        if self.reclaim.standalone.insert(hash) {
            self.reclaim.new_pins.extend_from_slice(&hash_record(hash));
        }
        if self.reclaim.new_pins.len() >= 36 * 1024 {
            self.flush_pins()?;
        }
        Ok(())
    }

    pub(super) fn flush_pins(&mut self) -> Result<()> {
        if self.reclaim.new_pins.is_empty() {
            return Ok(());
        }
        let path = self.dir.join(STANDALONE);
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        let disk_len = f.metadata()?.len();
        let len = disk_len - disk_len % 36;
        if len != disk_len {
            f.set_len(len)?;
        }
        if let Err(e) = f.write_all(&self.reclaim.new_pins) {
            f.set_len(len)?;
            return Err(e.into());
        }
        f.sync_data()?;
        if len == 0 {
            crate::storage::kernel_io::sync_dir(&self.dir)?;
        }
        self.reclaim.new_pins.clear();
        Ok(())
    }

    pub(crate) fn requires_segment_only_restore(&self) -> Result<bool> {
        Ok(self.purge_pending() || self.dir.join(REPACKED).try_exists()?)
    }

    fn tape_refs(&self, sid: u64) -> PathBuf {
        self.dir.with_file_name(format!("tape_{sid}.refs"))
    }

    fn tape_digest(&self, sid: u64) -> PathBuf {
        self.dir.with_file_name(format!("tape_{sid}.digest"))
    }

    pub(crate) fn save_tape_roots(&self, sid: u64, digest: Hash256, roots: MerkleRoots) -> Result<()> {
        let hashes = roots.expand(self)?;
        // The digest file ties the inventory to the exact segment, so an
        // inventory moved together with its digest cannot silently unpin the
        // wrong archived payloads. An inventory moved without it is not
        // detected. The digest has its own file because earlier builds read
        // the inventory as a count and records only, and ignore the digest
        // file. Write the digest first, so a new inventory is never visible
        // without it.
        atomic_write_bytes(&self.tape_digest(sid), &digest.0)?;
        let mut bytes = Vec::with_capacity(8 + hashes.len() * 36);
        bytes.extend_from_slice(&(hashes.len() as u64).to_le_bytes());
        bytes.extend(hashes.into_iter().flat_map(hash_record));
        atomic_write_bytes(&self.tape_refs(sid), &bytes)
    }

    pub(crate) fn mark_tape_roots(
        &self, sid: u64, digest: &Hash256, roots: &mut MerkleRoots,
    ) -> Result<bool> {
        let path = self.tape_refs(sid);
        if !path.try_exists()? {
            return Ok(false);
        }
        let bytes = fs::read(&path)?;
        let sized = |header: usize| {
            bytes.len() >= header
                && (bytes.len() - header) as u64
                    == u64::from_le_bytes(bytes[header - 8..header].try_into().unwrap()).saturating_mul(36)
        };
        let mismatch = || {
            DbError::Corruption(format!("tape roots in {path:?} belong to a different segment"))
        };
        // Inventories are 8 + 36n bytes. One that starts with the segment
        // digest is 40 + 36n, so the length alone tells the layouts apart.
        let records = if sized(40) {
            if bytes[..32] != digest.0 {
                return Err(mismatch());
            }
            &bytes[40..]
        } else if sized(8) {
            &bytes[8..]
        } else {
            return Err(DbError::Corruption(format!("invalid tape roots in {path:?}")));
        };
        // Inventories written by earlier builds have no digest file and stay
        // usable without the check.
        match fs::read(self.tape_digest(sid)) {
            Ok(stored) if stored != digest.0 => return Err(mismatch()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        roots.chunks.extend(decode_hashes(&path, records)?);
        Ok(true)
    }

    pub(crate) fn release_tape_roots(&self, sid: u64) {
        // Remove the digest first, so an interrupted release never leaves a digest
        // without its inventory. An earlier build's restore removes only the inventory,
        // so a digest can still be left behind after a rollback; the tape recovery docs
        // say to delete it.
        let _ = fs::remove_file(self.tape_digest(sid));
        let _ = fs::remove_file(self.tape_refs(sid));
    }

    pub(crate) fn purge_pending(&self) -> bool {
        !self.reclaim.pending.is_empty()
    }

    fn purge_candidate(&self, hash: &Hash256) -> bool {
        self.reclaim.pending.contains(hash) && !self.reclaim.standalone.contains(hash)
    }

    pub(crate) fn invalidate_visibility(&mut self) {
        self.reclaim.shared = None;
        self.reclaim.revision = self.reclaim.revision.wrapping_add(1);
    }

    pub(crate) fn needs_visibility(&self) -> bool {
        self.has_erased_payloads() && self.reclaim.shared.is_none()
    }

    pub(crate) fn visibility_revision(&self) -> u64 {
        self.reclaim.revision
    }

    pub(crate) fn install_visibility(
        &mut self, handle: &MerkleReadHandle, revision: u64, shared: HashSet<Hash256>,
    ) {
        if revision == self.reclaim.revision && Arc::ptr_eq(&handle.index, &self.index) {
            self.reclaim.shared = Some(shared);
        }
    }

    pub(crate) fn payload_erased(&self, hash: &Hash256) -> bool {
        self.reclaim.erased.contains(hash)
            && !self.reclaim.shared.as_ref().is_some_and(|s| s.contains(hash))
    }

    pub(crate) fn reference_payload(&mut self, hash: &Hash256) {
        self.reclaim.erased.remove(hash);
    }

    pub(crate) fn has_erased_payloads(&self) -> bool {
        !self.reclaim.erased.is_empty()
    }

    pub(crate) fn pending_references(&self) -> Option<Arc<HashSet<Hash256>>> {
        self.has_erased_payloads().then(|| Arc::clone(&self.reclaim.pending))
    }

    pub(crate) fn compaction_targets(
        &self,
        traces: Option<&HashSet<TraceId>>,
    ) -> Result<HashSet<TraceId>> {
        let idx = self
            .compaction_edges
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(idx
            .trace_owner_tenant
            .keys()
            .map(|t| TraceId::parse_lossless(t).0)
            .filter(|t| traces.is_none_or(|ids| ids.contains(t)))
            .collect())
    }

    /// Journal the closure before removing the only references to it. WAL replay
    /// is idempotent, including when the candidate was already swept.
    pub(crate) fn queue_purge(
        &mut self,
        mut roots: MerkleRoots,
        traces: &HashSet<TraceId>,
        mut deleted: HashMap<TraceId, HashSet<Hash256>>,
        shared: HashMap<TraceId, HashSet<Hash256>>,
    ) -> Result<()> {
        self.flush_pins()?;
        let affected = |trace: &str| traces.contains(&TraceId::parse_lossless(trace).0);
        // Content ownership is global, but the association between a trace and a
        // recorded compaction belongs to that trace alone.
        let mut exclusive = HashMap::new();
        for (trace, heads) in shared {
            // Inline stateless heads do not have local DAG entries, but still
            // determine which compaction associations can be kept.
            let removed = deleted.remove(&trace).unwrap_or_default();
            let mut gone = MerkleRoots {
                chunks: removed.clone(),
                heads: removed,
                ..Default::default()
            }
            .expand(self)?;
            let live = MerkleRoots {
                chunks: heads.clone(),
                heads,
                ..Default::default()
            }
            .expand(self)?;
            gone.retain(|h| !live.contains(h));
            exclusive.insert(trace, gone);
        }
        let mut retained_edges = Vec::new();
        let mut retained_heads = Vec::new();
        let remove = {
            let idx = self.compaction_edges.read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            roots.compaction(&idx, affected);
            for trace in idx.trace_owner_tenant.keys().filter(|t| affected(t.as_str())) {
                let Some(gone) = exclusive.get(&TraceId::parse_lossless(trace).0) else {
                    continue;
                };
                let drop_ref = |h: &[u8; 32]| gone.contains(&Hash256(*h));
                if let Some(head) = idx.trace_heads.get(trace)
                    && !drop_ref(head)
                {
                    retained_heads.push((trace.clone(), idx.trace_owner_tenant[trace].clone(), *head));
                }
                for id in idx.by_trace.get(trace).into_iter().flatten() {
                    let e = &idx.edges_by_id[id];
                    if !drop_ref(&e.pre_compaction_head)
                        && !drop_ref(&e.summary_node_hash)
                        && !e.post_compaction_first_hash.as_ref().is_some_and(drop_ref)
                        && !e.compacted_turn_hashes.iter().any(drop_ref)
                    {
                        retained_edges.push(e.clone());
                    }
                }
            }
            idx.trace_owner_tenant.keys().filter(|t| affected(t.as_str())).cloned().collect::<HashSet<_>>()
        };
        let mut hashes = roots.expand(self)?;
        hashes.remove(&Hash256::ZERO);
        // Deny newly captured addresses until the engine has applied the row
        // removals and marked surviving references, even on partial failure.
        self.invalidate_visibility();
        self.reclaim.erased.extend(hashes.iter().copied().filter(|h| !self.reclaim.standalone.contains(h)));
        if !hashes.is_subset(&self.reclaim.pending) {
            hashes.extend(self.reclaim.pending.iter().copied());
            let bytes: Vec<u8> = hashes.iter().copied().flat_map(hash_record).collect();
            atomic_write_bytes(&self.dir.join(PENDING), &bytes)?;
            self.reclaim.pending = Arc::new(hashes);
        }
        if !remove.is_empty() {
            // Even a trace with only opaque compaction hashes can retire a log
            // prefix without adding a physical pack candidate.
            if !self.dir.join(REPACKED).try_exists()? {
                File::create(self.dir.join(REPACKED))?.sync_all()?;
                crate::storage::kernel_io::sync_dir(&self.dir)?;
            }
            {
                let mut idx = self.compaction_edges.write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                idx.edges_by_id.retain(|_, e| !remove.contains(&e.trace_id));
                idx.by_trace.retain(|t, _| !remove.contains(t));
                idx.trace_owner_tenant.retain(|t, _| !remove.contains(t));
                idx.trace_heads.retain(|t, _| !remove.contains(t));
                idx.by_trace_summary.retain(|(t, _), _| !remove.contains(t));
                idx.compacted_by_edge.retain(|(t, _), _| !remove.contains(t));
                idx.by_trace_referenced.retain(|t, _| !remove.contains(t));
                idx.summary_depth.retain(|(t, _), _| !remove.contains(t));
                for edge in retained_edges {
                    idx.validate_and_insert_edge(edge)?;
                }
                for (trace, tenant, head) in retained_heads {
                    idx.set_trace_head(&trace, &tenant, head)?;
                }
            }
            self.rewrite_compaction_edges_log_atomic()?;
        }
        Ok(())
    }

    pub(crate) fn mark_store_roots(&self, roots: &mut MerkleRoots) -> Result<()> {
        let idx = self.compaction_edges.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        roots.compaction(&idx, |_| true);
        roots.chunks.extend(&self.reclaim.standalone);
        Ok(())
    }

    /// Called only for the database-owned `chunks` directory, under the data-dir
    /// writer lock. A crash between the two renames rolls back; after publication
    /// the old generation is disposable. Never open an empty replacement store.
    pub(crate) fn recover_repack(dir: &Path) -> Result<()> {
        let work = dir.with_file_name(".chunks-repack");
        if work.try_exists()? {
            if work.is_symlink() || !work.join("repack-v1").is_file() {
                // Only an empty directory can precede creation of the marker.
                // Never recursively remove an unrelated directory on startup.
                fs::remove_dir(&work)?;
                return Ok(());
            }
            let old = work.join("old");
            if old.try_exists()? && !dir.try_exists()? {
                fs::rename(&old, dir)?;
            }
            if !dir.try_exists()? {
                return Err(DbError::Corruption("missing Merkle generation during recovery".into()));
            }
            crate::storage::kernel_io::sync_dir(dir.join(".."))?;
            for path in [old, work.join("new")] {
                if path.try_exists()? {
                    fs::remove_dir_all(path)?;
                }
            }
            crate::storage::kernel_io::sync_dir(&work)?;
            fs::remove_file(work.join("repack-v1"))?;
            fs::remove_dir(work)?;
        }
        Ok(())
    }

    fn copy_repacked_chunk(&mut self, hash: Hash256, raw: &[u8]) -> Result<()> {
        // Match parallel ingest: large passthrough values must not be staged
        // into a single solid block beyond its decompression limit. Images
        // are already encoded: keep keyframes and deltas standalone, like the
        // original image writer, so later sweeps can see each FD01 base.
        if raw.starts_with(IMAGE_MAGIC)
            || raw.starts_with(IMAGE_DELTA_ENVELOPE_MAGIC)
            || (self.use_solid_blocks() && raw.len() >= self.solid_block_target_bytes())
        {
            self.write_chunk_raw_passthrough(hash, raw)?;
            return Ok(());
        }
        self.write_chunk(hash, raw)
    }

}

/// The active pack and DAG log are append-only. Freeze their lengths, not
/// their writers. Publication rechecks both the DB and Merkle generations.
pub(crate) struct LocalRepack {
    handle: MerkleReadHandle,
    packs: Vec<(u32, u64)>,
    dag_len: u64,
    // The compaction log is copied at snapshot time. Even additions that
    // preserve visibility must prevent publishing a stale copy.
    compaction_len: u64,
    standalone_count: usize,
    revision: u64,
    erased_count: usize,
    active_kid: Option<u32>,
    candidates: HashSet<Hash256>,
    max_ram: usize,
    profile: CompressionProfile,
}

impl LocalRepack {
    fn visit_dag(&self, mut visit: impl FnMut(DagNode) -> Result<()>) -> Result<()> {
        if self.dag_len.checked_rem(109) != Some(0) {
            return Err(DbError::Corruption("truncated DAG log during reclaim".into()));
        }
        let file = File::open(self.handle.dir.join("dag_nodes.log"))?;
        let mut reader = std::io::BufReader::new(file);
        let mut rec = [0; 109];
        for _ in 0..self.dag_len / 109 {
            reader.read_exact(&mut rec)?;
            visit(decode_remote_dag_record_any(&rec)?)?;
        }
        Ok(())
    }

    fn purge_candidate(&self, hash: &Hash256) -> bool {
        self.candidates.contains(hash)
    }

    fn protect_dependencies(hash: Hash256, raw: &[u8], live: &mut HashSet<Hash256>) -> Result<()> {
        // Do not interpret plain domain-0 blobs as manifests based on magic alone.
        if raw.starts_with(FASTCDC_MANIFEST_MAGIC) || raw.starts_with(IMAGE_DELTA_ENVELOPE_MAGIC) {
            let mut h = Blake3Hasher::new();
            h.update(&[0]);
            h.update(raw);
            if h.finalize() != hash.0 {
                if raw.starts_with(FASTCDC_MANIFEST_MAGIC) {
                    mark_manifest(raw, live)?;
                } else if raw.len() >= IMAGE_DELTA_ENVELOPE_HEADER_LEN {
                    let mut base = [0; 32];
                    base.copy_from_slice(&raw[4..36]);
                    live.insert(Hash256(base));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn build(&self, roots: MerkleRoots) -> Result<()> {
        let handle = &self.handle;
        let dir = &handle.dir;
        let work = dir.with_file_name(".chunks-repack");
        let dest = work.join("new");
        if dir.is_symlink() {
            return Err(DbError::Storage(
                "cannot replace symlinked Merkle directory".into(),
            ));
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let kind = entry.file_type()?;
            let pid_seq = |s: &str| {
                s.split_once('.')
                    .is_some_and(|(pid, seq)| pid.parse::<u32>().is_ok() && seq.parse::<u64>().is_ok())
            };
            let known = if kind.is_dir() {
                name == "merkle_idx"
                    || name
                        .strip_prefix("merkle_idx.restore_bak.")
                        .is_some_and(|pid| pid.parse::<u32>().is_ok())
            } else {
                kind.is_file()
                    && (known_chunk_file(&name)
                        || name
                            .strip_suffix(".tmp")
                            .and_then(|s| s.rsplit_once(".restore."))
                            .is_some_and(|(base, suffix)| known_chunk_file(base) && pid_seq(suffix))
                        || name.strip_prefix(".purge.pending.tmp.").is_some_and(pid_seq)
                        || name
                            .strip_prefix(".tmp.compaction_edges.")
                            .and_then(|s| s.strip_suffix(".log"))
                            .is_some_and(pid_seq))
            };
            if !known {
                return Err(DbError::Storage(format!(
                    "unexpected Merkle entry during reclaim: {name}"
                )));
            }
        }
        MerkleDagStore::recover_repack(dir)?;
        fs::create_dir(&work)?;
        File::create(work.join("repack-v1"))?.sync_all()?;
        let work_dir = crate::storage::kernel_io::DirSync::open(&work)?;
        work_dir.sync_all()?;
        fs::create_dir(&dest)?;
        File::create(dest.join(REPACKED))?.sync_all()?;
        for name in ["compaction_edges.log", STANDALONE] {
            let src = dir.join(name);
            if src.try_exists()? {
                fs::copy(src, dest.join(name))?;
                crate::storage::kernel_io::open_file_for_sync(dest.join(name))?.sync_all()?;
            }
        }
        let mut live = roots.expand_with(handle)?;
        live.retain(|h| self.purge_candidate(h));
        // Erased hashes a live root still reaches are exactly the ones a
        // visibility scan reports as shared. Only the rest need the journal.
        let visible = live.clone();
        let mut out = MerkleDagStore::open_with_max_ram_index_entries(
            &dest, handle.key_ring.clone(), self.max_ram,
        )?.with_profile(self.profile);
        // Retained nodes can share a parent or message with an erased chain.
        self.visit_dag(|node| {
            if !self.purge_candidate(&node.node_hash) {
                if self.purge_candidate(&node.chunk_hash) {
                    live.insert(node.chunk_hash);
                }
                let mut parent = node.parent_hash;
                while let Some(h) = parent {
                    if !self.purge_candidate(&h) || !live.insert(h) {
                        break;
                    }
                    let Some(p) = handle.get_dag_node(h)? else {
                        return Err(DbError::Corruption("missing shared DAG prefix".into()));
                    };
                    live.insert(p.chunk_hash);
                    parent = p.parent_hash;
                }
            }
            Ok(())
        })?;
        let mut deferred = HashSet::new();
        out.begin_solid_batch();
        // Validate one bounded pack at a time. A partial parse must never be
        // published: the upload reader deliberately tolerates a torn tail.
        for &(id, len) in &self.packs {
            let mut blocks = Vec::new();
            let mut chunks = Vec::new();
            let file = File::open(pack_path(&handle.dir, id))?;
            read_raw_pack_records(file.take(len), &mut blocks, &mut chunks)?;
            let parsed = blocks.iter().map(|b| b.record_bytes.len() as u64).sum::<u64>()
                + chunks.iter().map(|(_, b)| b.len() as u64).sum::<u64>();
            if parsed != len {
                return Err(DbError::Corruption(format!("incomplete Merkle pack {id}")));
            }
            for block in blocks {
                // Re-encode encrypted stores through the current key ring; a
                // block may predate an upgrade or key rotation.
                let mixed = handle.key_ring.is_some() || block.toc_entries.iter().any(|(h, _, _)| {
                    self.purge_candidate(h) && !live.contains(h)
                });
                for &(hash, _, size) in &block.toc_entries {
                    if self.purge_candidate(&hash) && !live.contains(&hash) {
                        deferred.insert(hash);
                        continue;
                    }
                    // FM01-sized entries can hide independent manifest
                    // references in solid blocks. Older repacks could also
                    // put a rescued FD01 delta in a solid block, so check any
                    // entry long enough for an envelope even when the
                    // unencrypted block itself is copied unchanged.
                    if mixed
                        || size % 32 == 16
                        || size as usize >= IMAGE_DELTA_ENVELOPE_HEADER_LEN
                    {
                        let raw = handle.read_blob(hash)?;
                        Self::protect_dependencies(hash, &raw, &mut live)?;
                        if mixed && !out.contains_chunk(&hash)? {
                            out.copy_repacked_chunk(hash, &raw)?;
                        }
                    }
                }
                if !mixed {
                    let pre = PrecompressedSolidBlock {
                        toc_entries: block.toc_entries,
                        raw_len: block.block_raw_len,
                        record_bytes: block.record_bytes,
                    };
                    out.write_solid_block_record(&pre, None, false)?;
                }
            }
            for (hash, record) in chunks {
                if self.purge_candidate(&hash) && !live.contains(&hash) {
                    deferred.insert(hash);
                    continue;
                }
                let raw = handle.decode_remote_chunk_record(hash, &record)?;
                Self::protect_dependencies(hash, &raw, &mut live)?;
                let compressed = match &handle.key_ring {
                    Some(ring) => ring.decrypt(&hash.0, &record[44..])?,
                    None => record[44..].to_vec(),
                };
                out.write_chunk_compressed(hash, &raw, compressed)?;
            }
        }
        // A rescued delta or manifest can make another deferred candidate
        // live, which in turn needs its own base. Queue each newly live
        // candidate exactly once, independent of pack order and chain depth.
        // Every dependency joins `live` so the journal below keeps it hidden.
        let mut rescue: Vec<Hash256> = deferred.intersection(&live).copied().collect();
        while let Some(hash) = rescue.pop() {
            let raw = handle.read_blob(hash)?;
            let mut deps = HashSet::new();
            Self::protect_dependencies(hash, &raw, &mut deps)?;
            for child in deps {
                if live.insert(child) && deferred.contains(&child) {
                    rescue.push(child);
                }
            }
            if !out.contains_chunk(&hash)? {
                out.copy_repacked_chunk(hash, &raw)?;
            }
        }
        out.end_solid_batch()?;
        let mut batch = Vec::new();
        self.visit_dag(|node| {
            if !self.purge_candidate(&node.node_hash) || live.contains(&node.node_hash) {
                batch.push(node);
                if batch.len() == 8192 {
                    out.commit_prepared_dag_nodes(std::mem::take(&mut batch))?;
                    out.flush_local_batch(false)?;
                }
            }
            Ok(())
        })?;
        out.commit_prepared_dag_nodes(batch)?;
        out.spill_ram_index_to_disk()?;
        drop(out);
        // The purge journal is not copied into the new generation. Rebuild it
        // from the erased hashes whose bytes stay behind only as a dependency
        // of a surviving FD01 delta, manifest or DAG node, so they remain
        // hidden after publication and reopen. A sweep that keeps no such
        // bytes publishes without a journal.
        let retained: Vec<u8> = live
            .iter()
            .copied()
            .filter(|h| self.purge_candidate(h) && !visible.contains(h))
            .flat_map(hash_record)
            .collect();
        if !retained.is_empty() {
            atomic_write_bytes(&dest.join(PENDING), &retained)?;
        }
        crate::storage::kernel_io::sync_dir(dest)?;
        Ok(())
    }

    // The snapshot prefix is immutable. While writers are quiescent, carry
    // forward just the appended records and any snapshot addresses they reuse.
    fn catch_up(&self, store: &mut MerkleDagStore) -> Result<()> {
        store.sync_local_only()?;
        let &(first, offset) = self.packs.last()
            .ok_or_else(|| DbError::Corruption("missing active pack at snapshot".into()))?;
        let dag_len = store.dag_log.metadata()?.len();
        if (first, offset) == (store.active_pack_id, store.active_pack_len)
            && dag_len == self.dag_len && self.erased_count == store.reclaim.erased.len()
        {
            return Ok(());
        }
        let dest = store.dir.with_file_name(".chunks-repack").join("new");
        let mut out = MerkleDagStore::open_with_max_ram_index_entries(
            &dest, self.handle.key_ring.clone(), self.max_ram,
        )?.with_profile(self.profile);
        let mut needed: HashSet<_> = self.candidates.difference(&store.reclaim.erased).copied().collect();
        out.begin_solid_batch();
        for id in first..=store.active_pack_id {
            let mut file = File::open(pack_path(&store.dir, id))?;
            let start = if id == first { offset } else { 0 };
            file.seek(SeekFrom::Start(start))?;
            let len = file.metadata()?.len();
            let mut blocks = Vec::new();
            let mut chunks = Vec::new();
            read_raw_pack_records(file, &mut blocks, &mut chunks)?;
            let parsed = blocks.iter().map(|b| b.record_bytes.len() as u64).sum::<u64>()
                + chunks.iter().map(|(_, b)| b.len() as u64).sum::<u64>();
            if start.checked_add(parsed) != Some(len) {
                return Err(DbError::Corruption(format!("incomplete Merkle pack tail {id}")));
            }
            for block in blocks {
                for &(hash, _, size) in &block.toc_entries {
                    if size % 32 == 16 || self.handle.key_ring.is_some() {
                        let raw = self.handle.read_blob(hash)?;
                        Self::protect_dependencies(hash, &raw, &mut needed)?;
                        if self.handle.key_ring.is_some() {
                            out.copy_repacked_chunk(hash, &raw)?;
                        }
                    }
                }
                if self.handle.key_ring.is_none() {
                    out.write_solid_block_record(&PrecompressedSolidBlock {
                        toc_entries: block.toc_entries,
                        raw_len: block.block_raw_len,
                        record_bytes: block.record_bytes,
                    }, None, false)?;
                }
            }
            for (hash, record) in chunks {
                let raw = self.handle.decode_remote_chunk_record(hash, &record)?;
                Self::protect_dependencies(hash, &raw, &mut needed)?;
                out.copy_repacked_chunk(hash, &raw)?;
            }
        }
        let mut records = Vec::new();
        read_raw_dags_from_log(&store.dir.join("dag_nodes.log"), self.dag_len, &mut records)?;
        if self.dag_len + records.len() as u64 * 109 != dag_len {
            return Err(DbError::Corruption("incomplete Merkle DAG tail".into()));
        }
        let mut nodes = Vec::with_capacity(records.len());
        for (_, record) in records {
            let node = decode_remote_dag_record_any(&record)?;
            needed.extend(node.parent_hash);
            needed.insert(node.chunk_hash);
            nodes.push(node);
        }
        // A new DAG suffix, manifest or dedup-only put may point into the
        // omitted prefix. Follow these dependencies even if no pack grew.
        let mut visited = HashSet::new();
        while !needed.is_empty() {
            for h in std::mem::take(&mut needed) {
                if !self.purge_candidate(&h) || !visited.insert(h) {
                    continue;
                }
                if let Some(node) = self.handle.get_dag_node(h)? {
                    needed.extend(node.parent_hash);
                    needed.insert(node.chunk_hash);
                    nodes.push(node);
                } else if !out.contains_chunk(&h)? {
                    let raw = self.handle.read_blob(h)?;
                    Self::protect_dependencies(h, &raw, &mut needed)?;
                    out.copy_repacked_chunk(h, &raw)?;
                }
            }
        }
        out.end_solid_batch()?;
        out.commit_prepared_dag_nodes(nodes)?;
        out.spill_ram_index_to_disk()?;
        crate::storage::kernel_io::sync_dir(dest)?;
        Ok(())
    }

    pub(crate) fn discard(self) -> Result<()> {
        MerkleDagStore::recover_repack(&self.handle.dir)
    }
}

impl MerkleDagStore {
    pub(crate) fn prepare_repack(&mut self, roots: &mut MerkleRoots) -> Result<LocalRepack> {
        self.sync_local_only()?;
        self.mark_store_roots(roots)?;
        let dir = &self.dir;
        let mut packs = Vec::new();
        for id in list_pack_ids(dir)? {
            packs.push((id, fs::metadata(pack_path(dir, id))?.len()));
        }
        packs.sort_unstable();
        Ok(LocalRepack {
            handle: self.read_handle(),
            packs,
            dag_len: self.dag_log.metadata()?.len(),
            compaction_len: self.compaction_log.metadata()?.len(),
            standalone_count: self.reclaim.standalone.len(),
            revision: self.reclaim.revision,
            erased_count: self.reclaim.erased.len(),
            active_kid: self.key_ring.as_ref().map(KeyRing::active_kid).transpose()?,
            candidates: self.reclaim.erased.iter().filter(|h| self.purge_candidate(h)).copied().collect(),
            max_ram: self.max_ram_index_entries,
            profile: self.compression_profile,
        })
    }

    pub(crate) fn repack_current(&self, plan: &LocalRepack) -> Result<bool> {
        Ok(Arc::ptr_eq(&self.index, &plan.handle.index)
            && self.remote_store.is_none()
            && self.reclaim.standalone.len() == plan.standalone_count
            && self.key_ring.as_ref().map(KeyRing::active_kid).transpose()? == plan.active_kid
            && self.reclaim.revision == plan.revision
            && self.compaction_log.metadata()?.len() == plan.compaction_len
            && self.dag_log.metadata()?.len() >= plan.dag_len
            && plan.packs.last().is_some_and(|&p| p <= (self.active_pack_id, self.active_pack_len)))
    }

    pub(crate) fn repack_readers_active(&self) -> bool {
        // Engine, columnar handle and snapshot. Other handles still hold old offsets.
        Arc::strong_count(&self.index) > 3
    }

    pub(crate) fn publish_repack(&mut self, plan: LocalRepack, read_only: &AtomicBool) -> Result<()> {
        plan.catch_up(self)?;
        let dir = self.dir.clone();
        let work = dir.with_file_name(".chunks-repack");
        let next = work.join("new");
        let old = work.join("old");
        let parent = crate::storage::kernel_io::DirSync::open(dir.join(".."))?;
        let work_dir = crate::storage::kernel_io::DirSync::open(&work)?;
        let cache_bytes = self.index.read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?.max_solid_cache_bytes;
        drop(plan);
        work_dir.sync_all()?;
        parent.sync_all()?;
        #[cfg(not(windows))]
        fs::rename(&dir, &old)?;
        #[cfg(windows)]
        self.rename_dir_with_handles_closed(&old, read_only)?;
        let publish = (|| -> Result<Self> {
            work_dir.sync_all()?;
            parent.sync_all()?;
            fs::rename(&next, &dir)?;
            parent.sync_all()?;
            Ok(Self::open_with_max_ram_index_entries(
                &dir, self.key_ring.clone(), self.max_ram_index_entries,
            )?.with_profile(self.compression_profile).with_solid_block_cache_bytes(cache_bytes))
        })();
        match publish {
            Ok(store) => *self = store,
            Err(e) => {
                // Never allow appends to a renamed file descriptor after an I/O failure.
                read_only.store(true, Ordering::Release);
                return Err(e);
            }
        }
        Self::recover_repack(&dir)?;
        parent.sync_all()?;
        Ok(())
    }

    /// Rename this store's directory to `to` with the store's own files closed.
    ///
    /// Windows refuses to rename a directory while any file below it is open (os error 5),
    /// whatever share mode the file was opened with. This store keeps three files in its
    /// directory open: the active pack, `dag_nodes.log` and `compaction_edges.log`. Their
    /// contents are already flushed (`catch_up` ran `sync_local_only`), so they are closed by
    /// replacing each with a read-only handle on the null device. Every write or flush through
    /// such a handle fails, so nothing can be appended before the store is replaced by the
    /// reopened generation, or latched read-only if publication fails.
    ///
    /// If the rename itself fails, the directory has not moved: the three files are reopened in
    /// place and the store stays usable, as it does on Unix. If reopening fails as well, the
    /// store is latched read-only and the rename error is returned.
    #[cfg(windows)]
    fn rename_dir_with_handles_closed(&mut self, to: &Path, read_only: &AtomicBool) -> Result<()> {
        let null = File::open(r"\\.\NUL")?;
        let (dag_null, compaction_null) = (null.try_clone()?, null.try_clone()?);
        // Each assignment drops, and so closes, the previous handle.
        self.active_pack = null;
        self.dag_log = dag_null;
        self.compaction_log = compaction_null;
        let Err(rename_error) = fs::rename(&self.dir, to) else {
            return Ok(());
        };
        if self.reopen_local_files().is_err() {
            read_only.store(true, Ordering::Release);
        }
        Err(rename_error.into())
    }

    /// Reopen the three append handles that `rename_dir_with_handles_closed` closed, at the
    /// positions they had: the active pack at `active_pack_len`, both logs in append mode.
    #[cfg(windows)]
    fn reopen_local_files(&mut self) -> Result<()> {
        let mut pack = OpenOptions::new()
            .read(true)
            .write(true)
            .open(pack_path(&self.dir, self.active_pack_id))?;
        pack.seek(SeekFrom::Start(self.active_pack_len))?;
        let log = |name: &str| OpenOptions::new().read(true).append(true).open(self.dir.join(name));
        let dag_log = log("dag_nodes.log")?;
        let compaction_log = log("compaction_edges.log")?;
        self.active_pack = pack;
        self.dag_log = dag_log;
        self.compaction_log = compaction_log;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visibility_snapshot_cannot_undo_a_dedup_hit_or_override_a_later_purge() {
        let root = std::env::temp_dir().join(format!("visibility_{}", SpanId::new_random()));
        let mut store = MerkleDagStore::open(root.join("chunks")).unwrap();
        let hash = store.intern_blob(b"shared").unwrap();
        let purge = |store: &mut MerkleDagStore| {
            let mut roots = MerkleRoots::default();
            roots.chunks.insert(hash);
            store
                .queue_purge(roots, &HashSet::new(), HashMap::new(), HashMap::new())
                .unwrap();
        };
        purge(&mut store);
        let handle = store.read_handle();
        let revision = store.visibility_revision();
        store.reference_payload(&hash);
        store.install_visibility(&handle, revision, HashSet::new());
        assert!(!store.payload_erased(&hash));
        purge(&mut store);
        store.install_visibility(&handle, revision, HashSet::from([hash]));
        assert!(store.payload_erased(&hash));
        assert!(store.needs_visibility());
        drop(handle);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn publication_catches_up_appends_and_dedup_hits_after_snapshot() {
        let root = std::env::temp_dir().join(format!("repack_tail_{}", SpanId::new_random()));
        for profile in [CompressionProfile::Fast, CompressionProfile::Balanced] {
            let dir = root.join("chunks");
            let mut store = MerkleDagStore::open(&dir).unwrap().with_profile(profile);
            let erased = store.intern_blob(b"only deleted").unwrap();
            let reused = store.intern_blob(b"reused").unwrap();
            let prefix = ChatMessage::new("user", "prefix");
            let (head, _) = store.intern_messages(std::slice::from_ref(&prefix)).unwrap();
            let data = vec![18; 4096];
            let attr = store.put_blob_fastcdc_large(&data).unwrap().blob_hash;
            let mut deleted = MerkleRoots::default();
            deleted.heads.extend(head);
            deleted.manifests.insert(attr);
            deleted.chunks.extend([erased, reused]);
            store
                .queue_purge(deleted, &HashSet::new(), HashMap::new(), HashMap::new())
                .unwrap();
            let mut live = MerkleRoots::default();
            let plan = store.prepare_repack(&mut live).unwrap();
            plan.build(live).unwrap();

            // Interleave actual writes deterministically between build and publication.
            let appended = store.intern_blob(b"new").unwrap();
            let (suffix, _) = store.intern_messages(&[prefix, ChatMessage::new("user", "suffix")]).unwrap();
            store.reference_payload(&reused);
            store.reference_payload(&attr);
            assert!(store.repack_current(&plan).unwrap());
            store.publish_repack(plan, &AtomicBool::new(false)).unwrap();
            drop(store);
            let store = MerkleDagStore::open(&dir).unwrap();
            assert!(store.read_blob(erased).is_err());
            assert_eq!(store.read_blob(reused).unwrap(), b"reused");
            assert_eq!(store.read_blob(appended).unwrap(), b"new");
            assert_eq!(store.reconstruct_messages(suffix.unwrap()).unwrap().len(), 2);
            assert_eq!(store.get_blob_fastcdc(&attr, data.len()).unwrap().unwrap(), data);
            drop(store);
            fs::remove_dir_all(&root).unwrap();
        }
    }

    #[test]
    fn repack_rebuilds_purge_journal_for_retained_delta_base() {
        let root = std::env::temp_dir().join(format!("repack_journal_{}", SpanId::new_random()));
        let dir = root.join("chunks");
        let mut store = MerkleDagStore::open(&dir).unwrap();
        let mut rng = crate::model::ids::Rng64::from_seed(9347);
        let mut pixels: Vec<u8> = (0..2048).flat_map(|_| rng.next_u64().to_le_bytes()).collect();
        let base = store.put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &pixels, None).unwrap();
        pixels[13] ^= 0xff;
        let frame = store
            .put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &pixels, Some(&base.media_hash))
            .unwrap();
        assert!(!base.is_delta && frame.is_delta);
        let shared = store.intern_blob(b"still referenced").unwrap();
        let swept = store.intern_blob(b"swept").unwrap();
        let mut deleted = MerkleRoots::default();
        deleted.chunks.extend([base.media_hash, shared, swept]);
        store
            .queue_purge(deleted, &HashSet::new(), HashMap::new(), HashMap::new())
            .unwrap();
        let mut live = MerkleRoots::default();
        live.chunks.extend([frame.media_hash, shared]);
        let plan = store.prepare_repack(&mut live).unwrap();
        plan.build(live).unwrap();
        assert!(store.repack_current(&plan).unwrap());
        store.publish_repack(plan, &AtomicBool::new(false)).unwrap();
        let check = |store: &MerkleDagStore| {
            // The erased base survives only as the FD01 dependency and stays
            // hidden; an erased hash a live root reaches needs no journal entry.
            assert!(store.purge_pending());
            assert!(store.payload_erased(&base.media_hash));
            assert!(!store.payload_erased(&shared));
            assert_eq!(store.read_blob(shared).unwrap(), b"still referenced");
            assert!(store.read_blob(swept).is_err());
            let image = store
                .get_raw_image_lossless(&frame.media_hash, MAX_IMAGE_PIXELS)
                .unwrap()
                .unwrap();
            assert_eq!(image.pixels, pixels);
        };
        check(&store);
        drop(store);
        let mut store = MerkleDagStore::open(&dir).unwrap();
        check(&store);

        // Once the delta is erased as well, nothing is retained and the
        // replacement generation has no journal.
        let mut deleted = MerkleRoots::default();
        deleted.chunks.insert(frame.media_hash);
        store
            .queue_purge(deleted, &HashSet::new(), HashMap::new(), HashMap::new())
            .unwrap();
        let mut live = MerkleRoots::default();
        live.chunks.insert(shared);
        let plan = store.prepare_repack(&mut live).unwrap();
        plan.build(live).unwrap();
        assert!(store.repack_current(&plan).unwrap());
        store.publish_repack(plan, &AtomicBool::new(false)).unwrap();
        drop(store);
        assert!(!dir.join(PENDING).exists());
        let store = MerkleDagStore::open(dir).unwrap();
        assert!(!store.purge_pending());
        assert!(store.read_blob(base.media_hash).is_err());
        assert!(store.read_blob(frame.media_hash).is_err());
        assert_eq!(store.read_blob(shared).unwrap(), b"still referenced");
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
}
