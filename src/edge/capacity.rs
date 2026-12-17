//! Admission uses an upper bound for the raw TEDG encoding. Pool byte
//! counters, recipe references and non-interned identifiers are maintained
//! incrementally. Reserve the longest legal varints and optional hashes per
//! row. This charges refcount increases up front.
use super::*;

pub(super) const WAL_LIMIT: usize = MAX_EDGE_SNAPSHOT_BYTES + 1024;

#[derive(Clone)]
pub(super) struct Capacity {
    pub inline_bytes: u64,
    pub recorder_bytes: u64,
    pub max_store_bytes: usize,
    pub checkpoint_attempts: u64,
    pub retry_at: u64,
}

impl Default for Capacity {
    fn default() -> Self {
        Self {
            inline_bytes: 0,
            recorder_bytes: 0,
            max_store_bytes: MAX_EDGE_SNAPSHOT_BYTES,
            checkpoint_attempts: 0,
            retry_at: 0,
        }
    }
}

impl TrajectEdgeDb {
    pub(super) fn limited_store(&self) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        if self.native_wal.is_some() {
            return true;
        }
        self.capacity.max_store_bytes < MAX_EDGE_SNAPSHOT_BYTES
    }

    /// Lower the session budget for ordinary telemetry. Flight clips and
    /// policy work may use the remaining space up to the hard snapshot cap.
    pub fn set_max_store_bytes(&mut self, bytes: usize) -> Result<()> {
        if bytes == 0 || bytes > MAX_EDGE_SNAPSHOT_BYTES {
            return Err(inv_arg("max_store_bytes must be between 1 and 268435456"));
        }
        self.capacity.max_store_bytes = bytes;
        Ok(())
    }

    #[inline(never)]
    pub(super) fn restore_capacity(&mut self) {
        // Run once for a decoded snapshot. Subsequent appends update just
        // the affected pools and identifier byte counts.
        let mut refs = 0u64;
        for b in self.chunks.blobs.values() {
            refs += b.chunk_hashes.len() as u64;
        }
        self.chunks.recipe_refs = refs;

        let mut inline = 0usize;
        for s in &self.spans {
            inline += s.span_id.len();
            if let Some(p) = &s.parent_span_id {
                inline += p.len();
            }
        }
        for e in &self.memory_edges {
            inline += e.from_id.len() + e.to_id.len();
        }
        for k in self.vectors.keys() {
            inline += k.len();
        }
        for k in self.memories.keys() {
            inline += k.len();
        }
        for c in &self.cache_bust_cliffs {
            inline += c.trace_id.len() + c.span_id.len();
        }
        for (id, _, _) in &self.trace_last_kv {
            inline += id.len();
        }
        self.capacity.inline_bytes = inline as u64;
    }

    // Fixed header, section counts, optional lengths, WAL watermark and epoch
    // fit in 512 bytes. For each row include fixed fields and at most 10 bytes
    // per varint. Lengths of heap-backed data are added separately.
    #[inline(never)]
    pub(super) fn ordinary_bytes(&self) -> u64 {
        512 + self.capacity.inline_bytes
            + self.strings.stored_bytes
            + 10 * self.strings.strings.len() as u64
            + self.chunks.stored_bytes
            + 62 * self.chunks.chunks.len() as u64
            + 62 * self.chunks.blobs.len() as u64
            + 32 * self.chunks.recipe_refs
            + self.vector_pool.stored_bytes
            + 80 * self.vector_pool.vectors.len() as u64
            + 148 * self.merkle_nodes.len() as u64
            + 72 * self.cache_bust_cliffs.len() as u64
            + 32 * self.trace_last_kv.len() as u64
            + 384 * self.spans.len() as u64
            + 128 * self.vectors.len() as u64
            + 128 * self.memories.len() as u64
            + 32 * self.memory_edges.len() as u64
            + 160 * self.frames.len() as u64
            // The ring starts each stream with a raw keyframe. Evicting that
            // frame pays for promoting a same-width delta to a new keyframe.
            // A new sample is charged at full width before encoding. Counting
            // all historical frames at raw width would exhaust the snapshot
            // budget before a compressed ring reached its sample limit.
            + self.sensor_stored_bytes
            + 64 * self.sensor_frames.len() as u64
            + self.compaction_ledger.encoded_bytes() as u64
    }

    pub(super) fn snapshot_bound(&self) -> u64 {
        self.ordinary_bytes() + self.capacity.recorder_bytes
    }

    #[inline(never)]
    pub(super) fn admit(&self, growth: usize) -> Result<()> {
        // Historical records have already been admitted. Older snapshots may
        // need to be exported even when the current estimate has no headroom.
        if self.wal_replaying {
            return Ok(());
        }
        let reserve = if self.flight_recorder.active_policy().is_some() {
            MAX_EDGE_WAL_FRAME_BYTES
        } else {
            0
        };
        let limit = self
            .capacity
            .max_store_bytes
            .min(MAX_EDGE_SNAPSHOT_BYTES - reserve);
        let projected = self.ordinary_bytes().saturating_add(growth as u64);
        if projected > limit as u64
            || projected.saturating_add(self.capacity.recorder_bytes)
                > MAX_EDGE_SNAPSHOT_BYTES as u64
        {
            return Err(too_large("edge store full: snapshot byte budget exceeded"));
        }
        Ok(())
    }

    // FastCDC emits chunks of at least MIN_CHUNK except the final slice.
    // Each chunk needs its hash, lengths, refcount, LZ4 wrapper (at most
    // raw + 5) and the recipe's 32-byte hash. Include the blob header too.
    pub(super) fn blob_growth(bytes: usize) -> usize {
        bytes
            .saturating_add((bytes / FASTCDC_MIN_CHUNK + 1).saturating_mul(99))
            .saturating_add(62)
    }

    // Five optional blobs, their trailing chunks, the span, interned strings,
    // one KV entry and a possible cache cliff. Tail turns need one additional
    // node, role and blob each. Prefix refcounts are already reserved.
    #[inline(never)]
    pub(super) fn admit_span(
        &self,
        payload: usize,
        trace: &str,
        id: &str,
        turns: usize,
    ) -> Result<()> {
        if turns > 100_000 {
            return Err(too_large("edge WAL Merkle depth exceeds replay limit"));
        }
        self.admit(
            Self::blob_growth(payload)
                .saturating_add(1536)
                .saturating_add(trace.len())
                .saturating_add(id.len())
                .saturating_add(turns.saturating_mul(320)),
        )
    }

    pub(super) fn effective_threshold(&self) -> usize {
        let configured = self.wal_checkpoint_threshold_bytes;
        // Zero disables automatic checkpoints. Skip the snapshot bound on that path.
        if configured == 0 {
            return 0;
        }
        let size = self.snapshot_bound() as usize;
        if size < DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES {
            return configured;
        }
        configured.max(size / 4)
    }

    pub(super) fn checkpoint_due(&self) -> bool {
        let threshold = self.effective_threshold();
        threshold > 0
            && self.wal_bytes_since_checkpoint >= (threshold as u64).max(self.capacity.retry_at)
    }

    #[inline(never)]
    pub(super) fn admit_wal(&self, payload_len: usize) -> Result<()> {
        let envelope = if self.is_encrypted() {
            EDGE_WAL_ENC_FRAME_HEADER_BYTES + xchacha20::TAG_LEN
        } else {
            0
        };
        let added = payload_len
            + EDGE_WAL_FRAME_HEADER_BYTES
            + envelope
            + if self.wal_bytes_since_checkpoint == 0 {
                5
            } else {
                0
            };
        if self.wal_bytes_since_checkpoint.saturating_add(added as u64) > WAL_LIMIT as u64 {
            return Err(too_large(
                "edge store full: WAL limit reached, checkpoint before writing",
            ));
        }
        Ok(())
    }

    /// [`Self::admit_wal`] for `frames` frames carrying `payload_bytes` in total, so a
    /// multi-frame write is refused as a whole before its first frame is written.
    #[inline(never)]
    pub(super) fn admit_wal_batch(&self, payload_bytes: usize, frames: usize) -> Result<()> {
        let envelope = if self.is_encrypted() {
            EDGE_WAL_ENC_FRAME_HEADER_BYTES + xchacha20::TAG_LEN
        } else {
            0
        };
        let added = (payload_bytes as u64)
            .saturating_add(
                (frames as u64).saturating_mul((EDGE_WAL_FRAME_HEADER_BYTES + envelope) as u64),
            )
            .saturating_add(if self.wal_bytes_since_checkpoint == 0 { 5 } else { 0 });
        if self.wal_bytes_since_checkpoint.saturating_add(added) > WAL_LIMIT as u64 {
            return Err(too_large(
                "edge store full: WAL limit reached, checkpoint before writing",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_admission_counts_file_header_frame_and_encryption_envelope() {
        for encrypted in [false, true] {
            let mut db = TrajectEdgeDb::new();
            if encrypted {
                db.set_encryption_key([47; 32]).unwrap();
            }
            db.enable_wal(true);
            db.set_wal_checkpoint_threshold(0);
            let mut control = db.clone();
            control.put_blob(b"small sample").unwrap();
            let frame_len = control.export_wal_bytes().len() - 5;
            db.wal_bytes_since_checkpoint = (WAL_LIMIT - frame_len + 1) as u64;
            let err = db.put_blob(b"small sample").unwrap_err();
            assert!(err.to_string().contains("WAL limit"));
            assert_eq!(db.stats().blobs, 0);
            assert!(db.export_wal_bytes().is_empty());
            assert_eq!(db.wal_stats().wal_seq, 0);
            db.wal_bytes_since_checkpoint -= 1;
            db.put_blob(b"small sample").unwrap();
            assert_eq!(db.stats().blobs, 1);
        }
    }

    // TRA-255: a sync delta logs several frames (memories, edge, one per new Merkle node
    // (TRA-45), span). Admission must cover the whole batch: a refusal leaves memory and
    // the WAL untouched, never a prefix.
    fn sync_source() -> TrajectEdgeDb {
        let mut source = TrajectEdgeDb::new();
        let convo = vec![
            ("system".to_string(), "edge sync capacity probe".to_string()),
            ("user".to_string(), "check the battery".to_string()),
        ];
        source
            .ingest_messages(
                "tr-cap",
                &convo,
                EdgeSpanMeta {
                    timestamp_ms: 1_000,
                    ..Default::default()
                },
            )
            .unwrap();
        source
            .remember("mem-1", "alice", "Alice prefers Rust", None, 1_000, 0.8)
            .unwrap();
        source
            .remember("mem-2", "alice", "Alice works on robotics", None, 1_100, 0.9)
            .unwrap();
        source.add_memory_edge("mem-1", "paired_with", "mem-2").unwrap();
        source
    }

    fn assert_sync_target_empty(db: &TrajectEdgeDb) {
        let s = db.stats();
        assert_eq!(
            (s.spans, s.memories, s.memory_edges, s.merkle_nodes, s.blobs),
            (0, 0, 0, 0, 0),
            "a refused sync delta must not change memory"
        );
    }

    #[test]
    fn sync_delta_wal_admission_is_all_or_nothing() {
        let source = sync_source();
        for encrypted in [false, true] {
            let mut target = TrajectEdgeDb::new();
            if encrypted {
                target.set_encryption_key([53; 32]).unwrap();
            }
            target.enable_wal(true);
            target.set_wal_checkpoint_threshold(0);
            let delta = source.build_sync_page(&target.sync_manifest(), 0);

            let mut control = target.clone();
            let applied = control.apply_sync_delta(&delta).unwrap();
            assert_eq!(
                (applied.spans_inserted, applied.memories_inserted, applied.edges_inserted),
                (1, 2, 1)
            );
            // 2 REMEMBER + 1 ADD_MEMORY_EDGE + 2 SYNC_MERKLE_NODE (TRA-45) + 1 INGEST_SPAN.
            assert_eq!(control.wal_stats().wal_seq, 6);
            let batch_len = control.export_wal_bytes().len() - 5;

            // Room for the first frames but not for the whole batch.
            target.wal_bytes_since_checkpoint = (WAL_LIMIT - batch_len + 1) as u64;
            let err = target.apply_sync_delta(&delta).unwrap_err();
            assert!(err.to_string().contains("WAL limit"), "{err}");
            assert_sync_target_empty(&target);
            assert!(target.export_wal_bytes().is_empty());
            assert_eq!(target.wal_stats().wal_seq, 0);

            // Exactly enough room: the delta applies and its frames replay to the same rows.
            target.wal_bytes_since_checkpoint -= 1;
            let applied = target.apply_sync_delta(&delta).unwrap();
            assert_eq!(
                (applied.spans_inserted, applied.memories_inserted, applied.edges_inserted),
                (1, 2, 1)
            );
            if !encrypted {
                let mut replica = TrajectEdgeDb::new();
                replica.apply_wal_bytes(&target.export_wal_bytes()).unwrap();
                let s = replica.stats();
                assert_eq!((s.spans, s.memories, s.memory_edges), (1, 2, 1));
            }
        }
    }

    // TRA-255 review: a synced span frame names its prompt head and never re-logs the
    // conversation; the node frames ahead of it hold each turn once. Re-logging made the
    // batch grow with the square of the conversation length, past WAL_LIMIT for pages that
    // fit the wire budget.
    #[test]
    fn synced_span_frames_log_the_prompt_head_not_the_conversation() {
        let mut source = TrajectEdgeDb::new();
        let mut convo: Vec<(String, String)> = Vec::new();
        let mut last_head = String::new();
        for i in 0..8u64 {
            convo.push(("user".to_string(), format!("turn {i} {}", "x".repeat(4096))));
            last_head = source
                .ingest_messages(
                    "tr-long",
                    &convo,
                    EdgeSpanMeta {
                        timestamp_ms: 1_000 + i,
                        ..Default::default()
                    },
                )
                .unwrap()
                .head_hash;
        }
        let turn_bytes: usize = convo.iter().map(|(r, c)| r.len() + c.len()).sum();

        let mut target = TrajectEdgeDb::new();
        target.enable_wal(true);
        target.set_wal_checkpoint_threshold(0);
        let delta = source.build_sync_page(&target.sync_manifest(), 0);
        assert!(!delta.has_more);
        let applied = target.apply_sync_delta(&delta).unwrap();
        assert_eq!((applied.spans_inserted, applied.merkle_nodes_inserted), (8, 8));
        // 8 node frames plus 8 small span frames. Each span frame re-logging its conversation
        // would add 36 turns of about 4 KiB, about 4.5x the turn bytes.
        let wal = target.export_wal_bytes();
        assert!(
            wal.len() < 2 * turn_bytes,
            "sync WAL is {} bytes for {turn_bytes} bytes of turns",
            wal.len()
        );

        let mut replica = TrajectEdgeDb::new();
        replica.apply_wal_bytes(&wal).unwrap();
        let s = replica.stats();
        assert_eq!((s.spans, s.merkle_nodes), (8, 8));
        assert_eq!(replica.reconstruct_conversation(&last_head).unwrap(), convo);
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn sync_test_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "tdb_edge_sync_wal_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // With automatic checkpoints disabled (zero interval), a batch that does not fit behind
    // the logged WAL is refused as a whole: no checkpoint, no frame, no change in memory.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn persistent_sync_delta_refused_by_wal_limit_writes_nothing() {
        let source = sync_source();
        let dir = sync_test_dir("no_auto_checkpoint");
        let path = dir.join("robot.tedge");
        let wal_path = TrajectEdgeDb::wal_path_for(&path);
        {
            let mut db = TrajectEdgeDb::open_persistent_with_options(&path, false, 0).unwrap();
            let delta = source.build_sync_page(&db.sync_manifest(), 0);
            let wal_len = std::fs::metadata(&wal_path).unwrap().len();
            let checkpoints = db.wal_stats().total_checkpoints;
            db.wal_bytes_since_checkpoint = WAL_LIMIT as u64 - 8;
            let err = db.apply_sync_delta(&delta).unwrap_err();
            assert!(err.to_string().contains("WAL limit"), "{err}");
            assert_sync_target_empty(&db);
            assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), wal_len);
            assert_eq!(db.wal_stats().total_checkpoints, checkpoints);

            db.wal_bytes_since_checkpoint = wal_len;
            db.apply_sync_delta(&delta).unwrap();
            assert_eq!(db.stats().spans, 1);
        }
        let reopened = TrajectEdgeDb::open_persistent(&path).unwrap();
        let s = reopened.stats();
        assert_eq!((s.spans, s.memories, s.memory_edges), (1, 2, 1));
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // With automatic checkpoints on, a batch that does not fit behind the logged WAL
    // checkpoints first (see the next test). When that checkpoint cannot run, the page is
    // refused with memory, WAL and snapshot unchanged.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn persistent_sync_delta_refused_when_its_checkpoint_fails_writes_nothing() {
        let source = sync_source();
        let dir = sync_test_dir("refused");
        let path = dir.join("robot.tedge");
        let wal_path = TrajectEdgeDb::wal_path_for(&path);
        {
            let mut db = TrajectEdgeDb::open_persistent(&path).unwrap();
            let delta = source.build_sync_page(&db.sync_manifest(), 0);
            let wal_len = std::fs::metadata(&wal_path).unwrap().len();
            let snapshot = std::fs::read(&path).unwrap();
            // The counter says the WAL is nearly full but the file is shorter, so the
            // checkpoint's WAL length check refuses to snapshot.
            db.wal_bytes_since_checkpoint = WAL_LIMIT as u64 - 8;
            let err = db.apply_sync_delta(&delta).unwrap_err();
            assert!(err.to_string().contains("refusing to checkpoint"), "{err}");
            assert_sync_target_empty(&db);
            assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), wal_len);
            assert_eq!(std::fs::read(&path).unwrap(), snapshot);

            db.wal_bytes_since_checkpoint = wal_len;
            db.apply_sync_delta(&delta).unwrap();
            assert_eq!(db.stats().spans, 1);
        }
        let reopened = TrajectEdgeDb::open_persistent(&path).unwrap();
        let s = reopened.stats();
        assert_eq!((s.spans, s.memories, s.memory_edges), (1, 2, 1));
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // TRA-255 review: base native code checkpointed between frames, so such a page applied.
    // A batch that does not fit behind the logged WAL must checkpoint first, not return
    // "WAL limit" on every retry.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn persistent_sync_delta_checkpoints_first_when_the_batch_does_not_fit() {
        let source = sync_source();
        let dir = sync_test_dir("checkpoint_first");
        let path = dir.join("robot.tedge");
        let wal_path = TrajectEdgeDb::wal_path_for(&path);
        let delta = {
            let mut db = TrajectEdgeDb::open_persistent(&path).unwrap();
            db.remember("mem-local", "bob", "logged before the page", None, 900, 0.5)
                .unwrap();
            let delta = source.build_sync_page(&db.sync_manifest(), 0);
            // Grow the logged WAL (sparse) to just under the limit, file and counter agreeing.
            let near_full = WAL_LIMIT as u64 - 8;
            std::fs::OpenOptions::new()
                .write(true)
                .open(&wal_path)
                .unwrap()
                .set_len(near_full)
                .unwrap();
            db.wal_bytes_since_checkpoint = near_full;
            let checkpoints = db.wal_stats().total_checkpoints;

            let applied = db.apply_sync_delta(&delta).unwrap();
            assert_eq!(
                (applied.spans_inserted, applied.memories_inserted, applied.edges_inserted),
                (1, 2, 1)
            );
            assert_eq!(db.wal_stats().total_checkpoints, checkpoints + 1);
            let wal_len = std::fs::metadata(&wal_path).unwrap().len();
            assert_eq!(wal_len, db.wal_bytes_since_checkpoint);
            assert!(wal_len < 64 * 1024, "WAL after checkpoint-first is {wal_len} bytes");
            delta
            // Dropped without another checkpoint: reopen replays the batch over the snapshot.
        };
        let reopened = TrajectEdgeDb::open_persistent(&path).unwrap();
        let s = reopened.stats();
        assert_eq!((s.spans, s.memories, s.memory_edges, s.merkle_nodes), (1, 3, 1, 2));
        let head = delta.spans[0].prompt_head_hash.clone().unwrap();
        assert_eq!(reopened.reconstruct_conversation(&head).unwrap().len(), 2);
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
