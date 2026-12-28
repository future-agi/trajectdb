//! Receiver-relative sync. A page is a prefix of a deterministic dependency
//! order: chunks, recipes, parent-first nodes, spans, memories, edges.
use super::*;

// Leave room for the JSON envelope and worst-case LZ4 overhead in a 32 MiB
// WAL frame. Track raw chunk bytes separately from serialized wire bytes, and
// bound per-page section counts and span/memory materialized budgets to match
// server ingest limits.
const PAGE_BYTES: usize = MAX_EDGE_WAL_FRAME_BYTES * 3 / 4;
const PAGE_MAX_CHUNKS: usize = 4_096;
const PAGE_MAX_SPANS: usize = 10_000;
const PAGE_MAX_MEMORIES: usize = 4_096;
const PAGE_MAX_CHUNK_RAW_BYTES: usize = MAX_EDGE_WAL_FRAME_BYTES;
const PAGE_MATERIALIZED_BYTES: usize = 64 * 1024 * 1024;
const PAGE_MATERIALIZED_TURNS: usize = 50_000;

struct Page {
    delta: EdgeSyncDelta,
    skip: usize,
    consumed: usize,
    wire: usize,
    raw: usize,
    mat_bytes: usize,
    mat_turns: usize,
}

impl Page {
    fn new(seq: u64, cursor: usize) -> Self {
        Self {
            delta: EdgeSyncDelta {
                sync_seq: seq,
                ..Default::default()
            },
            skip: cursor,
            consumed: 0,
            wire: 512,
            raw: 0,
            mat_bytes: 0,
            mat_turns: 0,
        }
    }

    // The caller stops at the first item that won't fit, before considering
    // anything that might depend on it. The cursor never counts receiver rows.
    #[inline(never)]
    fn accepts(
        &mut self,
        wire: usize,
        raw: usize,
        mat_bytes: usize,
        mat_turns: usize,
        cap_hit: bool,
    ) -> bool {
        if self.consumed < self.skip {
            self.consumed += 1;
            return false;
        }
        let first = self.consumed == self.skip;
        if self.wire.saturating_add(wire) > PAGE_BYTES
            || self.raw.saturating_add(raw) > PAGE_MAX_CHUNK_RAW_BYTES
            || self.consumed - self.skip >= MAX_SYNC_DELTA_ITEMS
            || cap_hit
            || (!first
                && (self.mat_bytes.saturating_add(mat_bytes) > PAGE_MATERIALIZED_BYTES
                    || self.mat_turns.saturating_add(mat_turns) > PAGE_MATERIALIZED_TURNS))
        {
            self.delta.has_more = true;
            if !first {
                self.delta.next_cursor = Some(self.consumed);
            }
            return false;
        }
        self.wire += wire;
        self.raw += raw;
        self.mat_bytes = self.mat_bytes.saturating_add(mat_bytes);
        self.mat_turns = self.mat_turns.saturating_add(mat_turns);
        self.consumed += 1;
        true
    }
}

// JSON escapes can turn a control byte into six bytes. Count common printable
// strings exactly so large text identifiers aren't charged a sixfold penalty.
#[inline(never)]
fn escaped(s: &str) -> usize {
    let mut total = 0usize;
    for &b in s.as_bytes() {
        total += match b {
            0..=31 => 6,
            b'"' | b'\\' => 2,
            _ => 1,
        };
    }
    total
}

#[inline(never)]
pub(super) fn edge_hash(from: &str, relation: &str, to: &str) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"TEDG-EDGE\0");
    for field in [from, relation, to] {
        hash_len_str(&mut h, field);
    }
    h.finalize()
}

#[inline(never)]
fn refill_hash_set(set: &mut Hash32Set, hashes: &[String]) {
    set.clear();
    for s in hashes {
        if let Ok(h) = parse_hash32(s) {
            set.insert(h);
        }
    }
}

// Keyed by 256-bit BLAKE3 ID digest to share existing HashMap<[u8; 32], usize>
// code across the span and memory inventories without extra WASM table types.
#[inline(never)]
fn refill_positions(map: &mut HashMap<[u8; 32], usize>, ids: &[String], hash_len: usize) {
    map.clear();
    let n = ids.len().min(hash_len);
    for (i, id) in ids[..n].iter().enumerate() {
        map.entry(blake3::hash(id.as_bytes())).or_insert(i);
    }
}

#[inline(never)]
fn key_requested(keys: Option<&Hash32Set>, prefix: &[u8], id: &str) -> bool {
    let Some(set) = keys else {
        return true;
    };
    let mut h = Blake3Hasher::new();
    h.update(prefix);
    h.update(id.as_bytes());
    set.contains(&h.finalize())
}

#[inline(never)]
fn record_opt_blobs(set: &mut Hash32Set, blobs: &[Option<[u8; 32]>]) {
    for &bh in blobs.iter().flatten() {
        set.insert(bh);
    }
}

impl TrajectEdgeDb {
    #[inline(never)]
    pub(super) fn memory_edge_hash(&self, e: &InternalMemoryEdge) -> [u8; 32] {
        edge_hash(&e.from_id, self.strings.resolve(e.relation_id), &e.to_id)
    }

    /// First page for pre-manifest callers. Counts cannot identify which spans
    /// are present and are ignored. If `has_more`, apply this page and continue
    /// with [`Self::build_sync_delta_page`] and its `next_cursor`.
    #[must_use = "Check has_more and continue with build_sync_delta_page using next_cursor"]
    pub fn build_sync_delta(
        &self,
        known: &HashSet<String>,
        _since_span_count: usize,
    ) -> EdgeSyncDelta {
        self.build_sync_delta_page(known, 0)
    }

    /// Page through the chunk-only compatibility format. Keep the sender and
    /// original chunk set fixed until `has_more` is false. New callers should use
    /// [`Self::build_sync_page`] with the receiver's complete manifest.
    pub fn build_sync_delta_page(&self, known: &HashSet<String>, cursor: usize) -> EdgeSyncDelta {
        let mut chunk_hashes = Vec::with_capacity(known.len());
        for h in known {
            chunk_hashes.push(h.clone());
        }
        let remote = EdgeSyncManifest {
            chunk_hashes,
            ..Default::default()
        };
        self.build_sync_page(&remote, cursor)
    }

    /// Use the same receiver manifest and unchanged sender for each page.
    /// Apply a page before passing its next_cursor. Restart from a fresh
    /// manifest if either peer changes independently during the exchange.
    pub fn build_sync_page(&self, remote: &EdgeSyncManifest, cursor: usize) -> EdgeSyncDelta {
        self.sync_page_inner(remote, None, &[], cursor, true)
    }

    /// First page for the keys returned by Prolly reconciliation. See
    /// [`Self::build_sync_page_for_keys`].
    pub fn build_sync_delta_for_keys(&self, keys: &[String]) -> EdgeSyncDelta {
        self.build_sync_page_for_keys(keys, 0)
    }

    /// Page through the items named by `keys`. A Merkle node is sent only when its own `node:` key
    /// is in the list, so the list must name every node that the receiver lacks, as a complete
    /// reconciliation does. Otherwise the receiver refuses the page; use
    /// [`Self::build_sync_page_for_keys_with_ancestors`] for a partial list.
    pub fn build_sync_page_for_keys(&self, keys: &[String], cursor: usize) -> EdgeSyncDelta {
        self.keyed_sync_page(keys, cursor, false)
    }

    /// Like [`Self::build_sync_page_for_keys`], but also sends every ancestor of the requested
    /// nodes and spans, which grows with the length of the conversation.
    pub fn build_sync_page_for_keys_with_ancestors(
        &self,
        keys: &[String],
        cursor: usize,
    ) -> EdgeSyncDelta {
        self.keyed_sync_page(keys, cursor, true)
    }

    #[inline(never)]
    pub(crate) fn keyed_sync_page(
        &self,
        keys: &[String],
        cursor: usize,
        include_ancestors: bool,
    ) -> EdgeSyncDelta {
        let mut key_set = Hash32Set::with_capacity(keys.len());
        let mut extra_nodes = Vec::new();
        for k in keys {
            key_set.insert(blake3::hash(k.as_bytes()));
            if let Some(hex) = k.strip_prefix("node:")
                && let Ok(h) = parse_hash32(hex)
            {
                extra_nodes.push(h);
            }
        }
        self.sync_page_inner(
            &EdgeSyncManifest::default(),
            Some(&key_set),
            &extra_nodes,
            cursor,
            include_ancestors,
        )
    }

    #[inline(never)]
    fn sync_page_inner(
        &self,
        remote: &EdgeSyncManifest,
        keys: Option<&Hash32Set>,
        extra_nodes: &[[u8; 32]],
        cursor: usize,
        include_ancestors: bool,
    ) -> EdgeSyncDelta {
        let mut page = Page::new(self.next_seq, cursor);
        let mut known_set = Hash32Set::new();
        let mut pos_map = HashMap::new();
        let mut required_nodes = Hash32Set::new();
        let mut referenced = Hash32Set::new();

        refill_positions(&mut pos_map, &remote.span_ids, remote.span_hashes.len());
        let mut spans = Vec::new();
        for span in &self.spans {
            // Apply and Prolly use the first local occurrence. Record it in
            // known_set before the known-hash test so retries skip later copies.
            let sid_hash = blake3::hash(span.span_id.as_bytes());
            if !known_set.insert(sid_hash)
                || !key_requested(keys, b"span:", &span.span_id)
                || pos_map.get(&sid_hash).is_some_and(|&i| {
                    parse_hash32(&remote.span_hashes[i]).ok()
                        == Some(self.canonical_span_hash(span))
                })
            {
                continue;
            }
            if let Some(head) = span.prompt_head_hash {
                self.collect_ancestors(head, &mut required_nodes);
            }
            record_opt_blobs(
                &mut referenced,
                &[
                    span.tool_args_blob,
                    span.tool_result_blob,
                    span.error_blob,
                    span.output_blob,
                    span.attrs_blob,
                ],
            );
            spans.push(span);
        }

        for &hash in extra_nodes {
            self.collect_ancestors(hash, &mut required_nodes);
        }
        known_set.clear();
        refill_positions(&mut pos_map, &remote.memory_ids, remote.memory_hashes.len());
        let mut memories: Vec<&str> = Vec::new();
        for (id, mem) in &self.memories {
            if key_requested(keys, b"mem:", id)
                && !pos_map
                    .get(&blake3::hash(id.as_bytes()))
                    .is_some_and(|&i| {
                        parse_hash32(&remote.memory_hashes[i]).ok()
                            == Some(self.canonical_memory_hash(mem, &[]))
                    })
            {
                referenced.insert(mem.content_blob);
                memories.push(id.as_str());
            }
        }
        pos_map.clear();
        heapsort_ord(&mut memories);

        for s in &remote.merkle_heads {
            if let Ok(head) = parse_hash32(s) {
                self.collect_ancestors(head, &mut known_set);
            }
        }
        // Sort ALL required nodes (including ancestors already present on the remote) in
        // parent-first order so `pos_map` computes exact full-chain materialized bytes even when
        // extending an already-synced conversation, while `nodes` emits only unsynced nodes.
        let mut all_req = Vec::new();
        for h in required_nodes.keys() {
            if let Some(n) = self.merkle_nodes.get(h) {
                all_req.push((*h, n));
            }
        }
        drop(required_nodes);
        sort_sync_merkle_nodes(&mut all_req);
        let mut nodes = Vec::new();
        for (h, n) in all_req {
            let p_bytes = n.parent.and_then(|p| pos_map.get(&p).copied()).unwrap_or(0);
            pos_map.insert(
                h,
                p_bytes
                    .saturating_add(self.strings.resolve(n.role_id).len())
                    .saturating_add(n.raw_len as usize)
                    .saturating_add(128),
            );
            // `pos_map` needs the whole chain, but a key list already names the missing nodes.
            if !known_set.contains(&h)
                && (include_ancestors || key_requested(keys, b"node:", &hex_encode(&h)))
            {
                referenced.insert(n.content_blob);
                nodes.push((h, n));
            }
        }

        refill_hash_set(&mut known_set, &remote.chunk_hashes);
        let mut chunk_keys: Vec<&[u8; 32]> = Vec::new();
        let mut shipped = Hash32Set::new();
        for hash in self.chunks.chunks.keys() {
            if !known_set.contains(hash)
                && (keys.is_none() || key_requested(keys, b"chunk:", &hex_encode(hash)))
            {
                chunk_keys.push(hash);
                shipped.insert(*hash);
            }
        }
        heapsort_ord(&mut chunk_keys);

        refill_hash_set(&mut known_set, &remote.blob_hashes);
        let mut blobs: Vec<&[u8; 32]> = Vec::new();
        for (hash, b) in &self.chunks.blobs {
            if known_set.contains(hash) {
                continue;
            }
            let mut any_shipped = false;
            let mut all_shipped = true;
            for ch in &b.chunk_hashes {
                if shipped.contains(ch) {
                    any_shipped = true;
                } else {
                    all_shipped = false;
                }
            }
            // Single-chunk recipes for an already-known chunk are synthesized by apply.
            if (referenced.contains(hash) && b.chunk_hashes.len() != 1)
                || (keys.is_none() && b.chunk_hashes.len() != 1)
                || (any_shipped && (keys.is_none() || all_shipped))
            {
                blobs.push(hash);
            }
        }
        drop(shipped);
        drop(referenced);
        heapsort_ord(&mut blobs);
        refill_hash_set(&mut known_set, &remote.edge_hashes);

        'emit: {
            for &hash in &chunk_keys {
                let chunk = &self.chunks.chunks[hash];
                if page.accepts(
                    160 + 4 * chunk.compressed.len().div_ceil(3),
                    chunk.raw_len as usize,
                    0,
                    0,
                    page.delta.chunks.len() >= PAGE_MAX_CHUNKS,
                ) {
                    page.delta.chunks.push(EdgeSyncChunk {
                        hash: hex_encode(hash),
                        raw_len: chunk.raw_len,
                        lz4_bytes: chunk.compressed.clone(),
                    });
                } else if page.delta.has_more {
                    break 'emit;
                }
            }
            for &hash in &blobs {
                let blob = &self.chunks.blobs[hash];
                let cost = if blob.chunk_hashes.len() > MAX_SYNC_DELTA_ITEMS {
                    usize::MAX
                } else {
                    192 + 67 * blob.chunk_hashes.len()
                };
                if page.accepts(cost, 0, 0, 0, false) {
                    let mut chunk_hashes = Vec::with_capacity(blob.chunk_hashes.len());
                    for h in &blob.chunk_hashes {
                        chunk_hashes.push(hex_encode(h));
                    }
                    page.delta.blobs.push(EdgeSyncBlob {
                        hash: hex_encode(hash),
                        raw_len: blob.raw_len,
                        chunk_hashes,
                    });
                } else if page.delta.has_more {
                    break 'emit;
                }
            }
            for (hash, node) in nodes {
                let role = self.strings.resolve(node.role_id);
                let node_mat = (node.raw_len as usize).saturating_add(role.len());
                if page.accepts(448 + escaped(role), 0, node_mat, 0, false) {
                    page.delta.merkle_nodes.push(self.node_to_sync(hash, node));
                } else if page.delta.has_more {
                    break 'emit;
                }
            }
            for s in spans {
                // Includes six optional 64-hex references and two full f64 displays.
                let mut wire =
                    1800 + escaped(&s.span_id) + s.parent_span_id.as_deref().map_or(0, escaped);
                for sid in [s.trace_id_str, s.name_id, s.kind_id, s.status_id] {
                    wire += escaped(self.strings.resolve(sid));
                }
                if let Some(sid) = s.model_id {
                    wire += escaped(self.strings.resolve(sid));
                }
                if let Some(sid) = s.tool_name_id {
                    wire += escaped(self.strings.resolve(sid));
                }
                let mut mat_bytes = 0usize;
                for bh in [
                    s.tool_args_blob,
                    s.tool_result_blob,
                    s.error_blob,
                    s.output_blob,
                    s.attrs_blob,
                ]
                .into_iter()
                .flatten()
                {
                    mat_bytes = mat_bytes.saturating_add(self.blob_raw_len(bh));
                }
                let (mat_turns, prompt_bytes) = match s.prompt_head_hash {
                    Some(head) => (
                        self.merkle_nodes.get(&head).map_or(0, |n| n.depth as usize),
                        pos_map
                            .get(&head)
                            .copied()
                            .unwrap_or_else(|| self.blob_raw_len(head)),
                    ),
                    None => (0, 0),
                };
                mat_bytes = mat_bytes.saturating_add(prompt_bytes);
                if page.accepts(
                    wire,
                    0,
                    mat_bytes,
                    mat_turns,
                    page.delta.spans.len() >= PAGE_MAX_SPANS,
                ) {
                    page.delta.spans.push(self.span_to_sync(s));
                } else if page.delta.has_more {
                    break 'emit;
                }
            }
            for id in memories {
                let mem = &self.memories[id];
                let dim = mem
                    .vec_hash
                    .and_then(|h| self.vector_pool.get(&h))
                    .map_or(0, |v| v.dim as usize);
                let wire =
                    512 + escaped(id) + escaped(self.strings.resolve(mem.user_id_str)) + 72 * dim;
                let mat_bytes = self.blob_raw_len(mem.content_blob);
                if page.accepts(
                    wire,
                    0,
                    mat_bytes,
                    0,
                    page.delta.memories.len() >= PAGE_MAX_MEMORIES,
                ) {
                    page.delta.memories.push(self.memory_to_sync(mem));
                } else if page.delta.has_more {
                    break 'emit;
                }
            }
            for edge in &self.memory_edges {
                if (!key_requested(keys, b"mem:", &edge.from_id)
                    && !key_requested(keys, b"mem:", &edge.to_id))
                    || known_set.contains(&self.memory_edge_hash(edge))
                {
                    continue;
                }
                let relation = self.strings.resolve(edge.relation_id);
                if page.accepts(
                    80 + escaped(&edge.from_id) + escaped(relation) + escaped(&edge.to_id),
                    0,
                    0,
                    0,
                    false,
                ) {
                    page.delta.memory_edges.push(EdgeMemoryEdge {
                        from_id: edge.from_id.clone(),
                        relation: relation.into(),
                        to_id: edge.to_id.clone(),
                    });
                } else if page.delta.has_more {
                    break 'emit;
                }
            }
        }
        page.delta
    }

    #[inline(never)]
    pub(super) fn blob_raw_len(&self, h: [u8; 32]) -> usize {
        self.chunks
            .blobs
            .get(&h)
            .map(|b| b.raw_len.min(usize::MAX as u64) as usize)
            .or_else(|| self.chunks.chunks.get(&h).map(|c| c.raw_len as usize))
            .unwrap_or(0)
    }

    #[inline(never)]
    fn collect_ancestors(&self, head: [u8; 32], out: &mut Hash32Set) {
        let mut current = Some(head);
        while let Some(h) = current {
            if !out.insert(h) {
                break;
            }
            current = self.merkle_nodes.get(&h).and_then(|n| n.parent);
        }
    }
}
