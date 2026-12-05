//! Ultra-Compact Zero-Dependency Local-AI Engine (`TrajectEdgeDb`).
//!
//! Engineered for phones (iOS / Android), edge robotics (Raspberry Pi / Jetson / ROS2),
//! desktop apps, and WebAssembly (`wasm32-unknown-unknown`) in browsers & edge workers.
//!
//! Core capabilities (pure Rust `std`, ZERO external crates):
//! 1. **Universal Content-Addressed Deduplication (BLAKE3 + FastCDC + LZ4):**
//!    - Unified chunk pool with Gear-hash FastCDC rolling boundaries (`2 KiB..8 KiB`)
//!      deduplicating prompt turns, tool args/results, span outputs, memory contents,
//!      vector document texts, and arbitrary binary blobs (`put_blob`/`get_blob`).
//!    - Merkle-DAG conversation prefix deduplication + KV-cache reuse & cliff analytics.
//!    - Temporal XOR-delta frame deduplication (`put_frame`/`get_frame`) for screen/camera streams.
//!    - Global string interning dictionary (`u32` IDs) for all repeated metadata.
//!    - Content-addressed SQ8 quantized vector pool (+ optional exact f32 + 1-bit sign sketch).
//!    - Lossless temporal float-XOR + zero-run RLE deduplication for robotics sensor rings.
//! 2. **Native Compact Vector Search** (Cosine / Dot / L2 + 1-bit Hamming prefilter + rerank).
//! 3. **Native BM25 Full-Text Search + Reciprocal Rank Fusion (RRF) Hybrid Search.**
//! 4. **Bi-Temporal Cognitive Agent Memory** (valid-time windows + 1-hop knowledge graph).
//! 5. **Trajectory Pattern Matching & On-Device Agent Loop Detection.**
//! 6. **Lightweight Embedded SQL Engine** over virtual tables (`spans`, `memories`, `vectors`,
//!    `sensors`, `kv_cache`, `agent_loops`, `dedup_stats`).
//! 7. **Single-Buffer / Single-File `.tedge` Binary Snapshot** (`TEDG\x01`, LZ4 + CRC32C verified
//!    BEFORE decompression, strict 256 MiB zip-bomb cap), **Crash-Safe `.tedge.wal` Micro-WAL**
//!    (`TEDW\x01`, `TDWF` CRC32C-framed append log with torn-tail recovery & atomic checkpoint),
//!    and **Bidirectional BLAKE3 Merkle-Hash Delta Sync** (`Edge <-> Cloud`).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
#[cfg(not(target_arch = "wasm32"))]
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codec::base64::{base64_decode, base64_encode, hex_decode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::codec::lz4;
use crate::codec::varint;
use crate::crypto::blake3::{self, Blake3Hasher};
use crate::crypto::crc32c::{crc32c, crc32c_append};
use crate::error::{DbError, Result};

/// `.tedge` file magic bytes (`TEDG`).
pub const EDGE_MAGIC: [u8; 4] = *b"TEDG";
/// `.tedge` binary format version (v2 persists `checkpoint_wal_seq` watermark; v1 still readable).
pub const EDGE_VERSION: u8 = 2;
/// Flag bit indicating LZ4-compressed canonical payload.
pub const EDGE_FLAG_LZ4: u8 = 0x01;
/// Hard safety cap against zip-bomb snapshots (256 MiB).
pub const MAX_EDGE_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
/// `.tedge.wal` stream/file magic bytes (`TEDW`).
pub const EDGE_WAL_MAGIC: [u8; 4] = *b"TEDW";
/// `.tedge.wal` binary format version.
pub const EDGE_WAL_VERSION: u8 = 1;
/// Per-frame micro-WAL magic bytes (`TDWF`).
pub const EDGE_WAL_FRAME_MAGIC: [u8; 4] = *b"TDWF";
/// Fixed micro-WAL frame header size: magic(4) + seq(8) + op_tag(1) + payload_len(4) + crc32c(4).
pub const EDGE_WAL_FRAME_HEADER_BYTES: usize = 21;
/// Hard safety cap per single micro-WAL frame payload (32 MiB).
pub const MAX_EDGE_WAL_FRAME_BYTES: usize = 32 * 1024 * 1024;
/// Default WAL auto-checkpoint threshold (4 MiB).
pub const DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES: usize = 4 * 1024 * 1024;
/// Default bounded capacity for robotics sensor ring buffer.
pub const DEFAULT_MAX_SENSOR_FRAMES: usize = 100_000;

const WAL_OP_INGEST_SPAN: u8 = 1;
const WAL_OP_INGEST_MESSAGES: u8 = 2;
const WAL_OP_PUT_BLOB: u8 = 3;
const WAL_OP_PUT_FRAME: u8 = 4;
const WAL_OP_UPSERT_VECTOR: u8 = 5;
const WAL_OP_REMEMBER: u8 = 6;
const WAL_OP_INVALIDATE_MEMORY: u8 = 7;
const WAL_OP_ADD_MEMORY_EDGE: u8 = 8;
const WAL_OP_INGEST_SENSOR_FRAME: u8 = 9;
const MAX_SYNC_DELTA_ITEMS: usize = 100_000;

const FASTCDC_THRESHOLD: usize = 4096;
const FASTCDC_MIN_CHUNK: usize = 2048;
const FASTCDC_AVG_CHUNK: usize = 4096;
const FASTCDC_MAX_CHUNK: usize = 8192;
// Normalized FastCDC masks (13 bits before AVG_CHUNK, 11 bits after AVG_CHUNK)
const FASTCDC_MASK_S: u64 = 0x0000_d900_0353_0000;
const FASTCDC_MASK_L: u64 = 0x0000_d900_0003_0000;

const MAX_FRAME_DELTA_CHAIN: u16 = 64;
const SENSOR_KEYFRAME_INTERVAL: u32 = 64;
const MAX_SECTION_ITEMS: usize = 10_000_000;
const MAX_STORED_CHUNK_RAW_BYTES: u32 = 64 * 1024;
const MAX_INITIAL_CAPACITY: usize = 4096;
const MAX_SNAPSHOT_BM25_BYTES: usize = 32 * 1024 * 1024;
const MAX_SNAPSHOT_BM25_DOC_BYTES: usize = 128 * 1024;
const MAX_SNAPSHOT_SENSOR_SAMPLES: usize = 64 * 1024 * 1024;
const RRF_K: f64 = 60.0;

/// Deterministic 256-entry 64-bit Gear hash table generated at compile time (SplitMix64).
const GEAR_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    let mut state = 0x5445_4447_2026_0001u64; // "TEDG" seed
    while i < 256 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
};

/// Pure-Rust Gear-hash FastCDC rolling chunker.
/// Returns slice views over `data` with content-defined boundaries (`2 KiB..8 KiB` for `>= 4 KiB`).
pub fn fastcdc_chunk(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    if data.len() < FASTCDC_THRESHOLD {
        return vec![data];
    }
    let mut chunks = Vec::with_capacity(data.len() / FASTCDC_AVG_CHUNK + 2);
    let mut offset = 0usize;
    while offset < data.len() {
        let remaining = data.len() - offset;
        if remaining <= FASTCDC_MIN_CHUNK {
            chunks.push(&data[offset..]);
            break;
        }
        let max_len = remaining.min(FASTCDC_MAX_CHUNK);
        let normal_end = remaining.min(FASTCDC_AVG_CHUNK);
        let slice = &data[offset..offset + max_len];
        let mut fp: u64 = 0;
        let mut i = FASTCDC_MIN_CHUNK;
        let mut cut = max_len;

        while i < normal_end {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[slice[i] as usize]);
            if (fp & FASTCDC_MASK_S) == 0 {
                cut = i + 1;
                break;
            }
            i += 1;
        }
        if cut == max_len {
            while i < max_len {
                fp = (fp << 1).wrapping_add(GEAR_TABLE[slice[i] as usize]);
                if (fp & FASTCDC_MASK_L) == 0 {
                    cut = i + 1;
                    break;
                }
                i += 1;
            }
        }
        chunks.push(&data[offset..offset + cut]);
        offset += cut;
    }
    chunks
}

// ── Public Data Types ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EdgeDistanceMetric {
    #[default]
    Cosine,
    Dot,
    L2,
}

impl EdgeDistanceMetric {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "dot" | "ip" | "inner_product" => Self::Dot,
            "l2" | "euclidean" => Self::L2,
            _ => Self::Cosine,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct EdgeSpanMeta {
    pub span_id: Option<String>,
    pub parent_span_id: Option<String>,
    pub name: Option<String>,
    pub kind: Option<String>,
    pub model: Option<String>,
    pub tool_name: Option<String>,
    pub tool_args: Option<String>,
    pub tool_result: Option<String>,
    pub status: Option<String>,
    pub error_message: Option<String>,
    pub timestamp_ms: u64,
    pub latency_ms: f64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
    pub output_text: Option<String>,
    pub attrs: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone)]
pub struct EdgeSpan {
    pub span_id: String,
    pub trace_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub kind: String,
    pub model: Option<String>,
    pub tool_name: Option<String>,
    pub tool_args: Option<String>,
    pub tool_result: Option<String>,
    pub status: String,
    pub error_message: Option<String>,
    pub timestamp_ms: u64,
    pub latency_ms: f64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
    pub prompt_head_hash: Option<String>,
    pub output_text: Option<String>,
    pub messages: Option<Vec<(String, String)>>,
    pub attrs: BTreeMap<String, JsonValue>,
}

impl Default for EdgeSpan {
    fn default() -> Self {
        Self {
            span_id: String::new(),
            trace_id: String::new(),
            parent_span_id: None,
            name: String::new(),
            kind: "llm".to_string(),
            model: None,
            tool_name: None,
            tool_args: None,
            tool_result: None,
            status: "ok".to_string(),
            error_message: None,
            timestamp_ms: 0,
            latency_ms: 0.0,
            input_tokens: 0,
            output_tokens: 0,
            cost_usd: 0.0,
            prompt_head_hash: None,
            output_text: None,
            messages: None,
            attrs: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EdgeIngestResult {
    pub span_id: String,
    pub trace_id: String,
    pub head_hash: String,
    pub total_turns: usize,
    pub reused_prefix_turns: usize,
    pub new_nodes: usize,
    pub logical_bytes: u64,
    pub physical_bytes_added: u64,
    pub kv_cache_reuse_ratio: f64,
}

#[derive(Debug, Clone)]
pub struct EdgeCacheBustCliff {
    pub trace_id: String,
    pub span_id: String,
    pub turn_index: usize,
    pub total_turns: usize,
    pub previous_reuse_ratio: f64,
    pub current_reuse_ratio: f64,
    pub busted_tokens_est: u64,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeKvCacheStats {
    pub total_conversations: u64,
    pub total_merkle_nodes: usize,
    pub total_logical_bytes: u64,
    pub total_physical_bytes: u64,
    pub compression_dedup_ratio: f64,
    pub total_turns_ingested: u64,
    pub reused_prefix_turns: u64,
    pub kv_cache_reuse_ratio: f64,
    pub cache_bust_cliffs: Vec<EdgeCacheBustCliff>,
}

#[derive(Debug, Clone)]
pub struct EdgeSearchHit {
    pub id: String,
    pub kind: String,
    pub namespace: String,
    pub score: f64,
    pub text: Option<String>,
    pub metadata: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone)]
pub struct EdgeMemory {
    pub id: String,
    pub user_id: String,
    pub content: String,
    pub embedding: Option<Vec<f32>>,
    pub valid_from_ms: u64,
    pub valid_until_ms: Option<u64>,
    pub ingested_at_ms: u64,
    pub importance: f32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeMemoryEdge {
    pub from_id: String,
    pub relation: String,
    pub to_id: String,
}

#[derive(Debug, Clone)]
pub struct EdgeMemoryNeighbor {
    pub relation: String,
    pub direction: String,
    pub target_id: String,
    pub target_content: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EdgeMemoryHit {
    pub id: String,
    pub user_id: String,
    pub content: String,
    pub score: f64,
    pub valid_from_ms: u64,
    pub valid_until_ms: Option<u64>,
    pub importance: f32,
    pub neighbors: Vec<EdgeMemoryNeighbor>,
}

#[derive(Debug, Clone)]
pub struct EdgeLoopFinding {
    pub trace_id: String,
    pub step_signature: String,
    pub repeat_count: usize,
    pub start_index: usize,
    pub span_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EdgeSensorFrame {
    pub episode_id: String,
    pub timestamp_ms: u64,
    pub modality: String,
    pub values: Vec<f32>,
}

#[derive(Debug, Clone)]
pub struct EdgeQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<JsonValue>>,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeDedupStats {
    pub logical_bytes_total: u64,
    pub stored_bytes_total: u64,
    pub dedup_ratio: f64,
    pub unique_chunks: usize,
    pub total_chunk_refs: u64,
    pub chunk_logical_bytes: u64,
    pub chunk_stored_bytes: u64,
    pub unique_strings: usize,
    pub total_string_refs: u64,
    pub string_logical_bytes: u64,
    pub string_stored_bytes: u64,
    pub unique_vectors: usize,
    pub total_vector_refs: u64,
    pub vector_logical_bytes: u64,
    pub vector_stored_bytes: u64,
    pub frames_stored: usize,
    pub frame_logical_bytes: u64,
    pub frame_stored_bytes: u64,
    pub sensor_frames_stored: usize,
    pub sensor_logical_bytes: u64,
    pub sensor_stored_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeStats {
    pub spans: usize,
    pub merkle_nodes: usize,
    pub blobs: usize,
    pub vectors: usize,
    pub memories: usize,
    pub memory_edges: usize,
    pub frames: usize,
    pub sensor_frames: usize,
    pub kv_cache: EdgeKvCacheStats,
    pub dedup: EdgeDedupStats,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeWalStats {
    pub enabled: bool,
    pub persistent_file: bool,
    pub sync_on_append: bool,
    pub wal_seq: u64,
    pub frames_since_checkpoint: u64,
    pub bytes_since_checkpoint: u64,
    pub checkpoint_threshold_bytes: usize,
    pub needs_checkpoint: bool,
    pub total_checkpoints: u64,
    pub recovered_frames: u64,
    pub truncated_tail_bytes: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeWalReplayReport {
    pub frames_replayed: u64,
    pub valid_bytes: usize,
    pub truncated_tail_bytes: usize,
    pub last_seq: u64,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeCheckpointReport {
    pub snapshot_bytes: usize,
    pub wal_bytes_cleared: u64,
    pub wal_frames_cleared: u64,
    pub total_checkpoints: u64,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeSyncManifest {
    pub chunk_hashes: Vec<String>,
    pub merkle_heads: Vec<String>,
    pub span_ids: Vec<String>,
    pub memory_ids: Vec<String>,
    pub sync_seq: u64,
}

#[derive(Debug, Clone)]
pub struct EdgeSyncChunk {
    pub hash: String,
    pub raw_len: u32,
    pub lz4_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct EdgeSyncBlob {
    pub hash: String,
    pub raw_len: u64,
    pub chunk_hashes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EdgeSyncMerkleNode {
    pub hash: String,
    pub parent: Option<String>,
    pub depth: u32,
    pub role: String,
    pub content_blob: String,
    pub raw_len: u32,
    pub token_est: u32,
}

#[derive(Debug, Clone)]
pub struct EdgeSyncSpan {
    pub span_id: String,
    pub trace_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub kind: String,
    pub model: Option<String>,
    pub tool_name: Option<String>,
    pub tool_args_blob: Option<String>,
    pub tool_result_blob: Option<String>,
    pub status: String,
    pub error_blob: Option<String>,
    pub timestamp_ms: u64,
    pub latency_ms: f64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
    pub prompt_head_hash: Option<String>,
    pub output_blob: Option<String>,
    pub attrs_blob: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EdgeSyncMemory {
    pub id: String,
    pub user_id: String,
    pub content_blob: String,
    pub content_override: Option<String>,
    pub embedding: Option<Vec<f32>>,
    pub valid_from_ms: u64,
    pub valid_until_ms: Option<u64>,
    pub ingested_at_ms: u64,
    pub importance: f32,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeSyncDelta {
    pub sync_seq: u64,
    pub from_span_count: usize,
    pub chunks: Vec<EdgeSyncChunk>,
    pub blobs: Vec<EdgeSyncBlob>,
    pub merkle_nodes: Vec<EdgeSyncMerkleNode>,
    pub spans: Vec<EdgeSyncSpan>,
    pub memories: Vec<EdgeSyncMemory>,
    pub memory_edges: Vec<EdgeMemoryEdge>,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeSyncApplyResult {
    pub chunks_inserted: usize,
    pub chunks_deduped: usize,
    pub merkle_nodes_inserted: usize,
    pub spans_inserted: usize,
    pub spans_skipped: usize,
    pub memories_inserted: usize,
    pub memories_updated: usize,
    pub edges_inserted: usize,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct NativeWalState {
    db_path: PathBuf,
    wal_path: PathBuf,
    file: Option<fs::File>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Clone for NativeWalState {
    fn clone(&self) -> Self {
        // Clones detach from the live WAL file descriptor so two instances never race on disk.
        Self {
            db_path: self.db_path.clone(),
            wal_path: self.wal_path.clone(),
            file: None,
        }
    }
}

// ── Internal Universal Deduplication Stores ──────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct StringPool {
    strings: Vec<String>,
    lookup: HashMap<String, u32>,
    total_refs: u64,
    logical_bytes: u64,
    stored_bytes: u64,
}

impl Default for StringPool {
    fn default() -> Self {
        let mut lookup = HashMap::new();
        lookup.insert(String::new(), 0);
        Self {
            strings: vec![String::new()],
            lookup,
            total_refs: 0,
            logical_bytes: 0,
            stored_bytes: 0,
        }
    }
}

impl StringPool {
    fn intern(&mut self, s: &str) -> u32 {
        self.total_refs += 1;
        self.logical_bytes += s.len() as u64;
        if let Some(&id) = self.lookup.get(s) {
            return id;
        }
        let id = self.strings.len() as u32;
        self.stored_bytes += s.len() as u64;
        let owned = s.to_string();
        self.lookup.insert(owned.clone(), id);
        self.strings.push(owned);
        id
    }

    fn resolve(&self, id: u32) -> &str {
        self.strings.get(id as usize).map(String::as_str).unwrap_or("")
    }

    fn unique_count(&self) -> usize {
        self.strings.len().saturating_sub(1)
    }
}

#[derive(Debug, Clone)]
struct StoredChunk {
    raw_len: u32,
    compressed: Vec<u8>,
    ref_count: u64,
}

#[derive(Debug, Clone)]
struct BlobRecipe {
    raw_len: u64,
    chunk_hashes: Vec<[u8; 32]>,
    ref_count: u64,
}

#[derive(Debug, Clone, Default)]
struct ChunkPool {
    chunks: HashMap<[u8; 32], StoredChunk>,
    blobs: HashMap<[u8; 32], BlobRecipe>,
    total_chunk_refs: u64,
    logical_bytes: u64,
    stored_bytes: u64,
}

impl ChunkPool {
    /// Put arbitrary bytes via FastCDC + BLAKE3 + LZ4. Returns `(blob_hash, physical_bytes_added)`.
    fn put(&mut self, bytes: &[u8]) -> ([u8; 32], u64) {
        let blob_hash = blake3::hash(bytes);
        self.logical_bytes += bytes.len() as u64;

        if let Some(recipe) = self.blobs.get_mut(&blob_hash) {
            recipe.ref_count += 1;
            let chunk_count = recipe.chunk_hashes.len() as u64;
            self.total_chunk_refs += chunk_count;
            let hashes = recipe.chunk_hashes.clone();
            for ch in hashes {
                if let Some(c) = self.chunks.get_mut(&ch) {
                    c.ref_count += 1;
                }
            }
            return (blob_hash, 0);
        }

        let slices = fastcdc_chunk(bytes);
        let mut chunk_hashes = Vec::with_capacity(slices.len());
        let mut added: u64 = 0;

        for slice in slices {
            let ch = blake3::hash(slice);
            chunk_hashes.push(ch);
            self.total_chunk_refs += 1;
            if let Some(existing) = self.chunks.get_mut(&ch) {
                existing.ref_count += 1;
            } else {
                let compressed = lz4::compress(slice);
                let clen = compressed.len() as u64;
                added += clen;
                self.stored_bytes += clen;
                self.chunks.insert(
                    ch,
                    StoredChunk {
                        raw_len: slice.len() as u32,
                        compressed,
                        ref_count: 1,
                    },
                );
            }
        }

        self.blobs.insert(
            blob_hash,
            BlobRecipe {
                raw_len: bytes.len() as u64,
                chunk_hashes,
                ref_count: 1,
            },
        );
        (blob_hash, added)
    }

    fn get(&self, blob_hash: &[u8; 32]) -> Result<Vec<u8>> {
        let recipe = self
            .blobs
            .get(blob_hash)
            .ok_or_else(|| DbError::NotFound(format!("blob {} not found", hex_encode(blob_hash))))?;
        if recipe.raw_len > MAX_EDGE_SNAPSHOT_BYTES as u64 {
            return Err(DbError::PayloadTooLarge(format!(
                "blob recipe length {} exceeds safety limit {MAX_EDGE_SNAPSHOT_BYTES}",
                recipe.raw_len
            )));
        }
        let init_cap = usize::try_from(recipe.raw_len)
            .unwrap_or(64 * 1024)
            .min(64 * 1024);
        let mut out = Vec::with_capacity(init_cap);
        for ch in &recipe.chunk_hashes {
            let chunk = self.chunks.get(ch).ok_or_else(|| {
                DbError::Corruption(format!("missing chunk {} in blob", hex_encode(ch)))
            })?;
            if chunk.raw_len > MAX_STORED_CHUNK_RAW_BYTES {
                return Err(DbError::Corruption(format!(
                    "chunk declared raw_len {} exceeds max {}",
                    chunk.raw_len, MAX_STORED_CHUNK_RAW_BYTES
                )));
            }
            let raw = lz4::decompress_bounded(&chunk.compressed, chunk.raw_len as usize)?;
            if raw.len() != chunk.raw_len as usize {
                return Err(DbError::Corruption("chunk decompressed length mismatch".into()));
            }
            let next_len = out.len().checked_add(raw.len()).ok_or_else(|| {
                DbError::PayloadTooLarge("blob expansion overflowed usize".into())
            })?;
            if next_len > MAX_EDGE_SNAPSHOT_BYTES {
                return Err(DbError::PayloadTooLarge(format!(
                    "blob expansion {next_len} exceeds safety limit {MAX_EDGE_SNAPSHOT_BYTES}"
                )));
            }
            out.extend_from_slice(&raw);
        }
        if out.len() as u64 != recipe.raw_len {
            return Err(DbError::Corruption(format!(
                "blob reconstructed length {} != declared {}",
                out.len(),
                recipe.raw_len
            )));
        }
        Ok(out)
    }

    fn get_string(&self, blob_hash: &[u8; 32]) -> Result<String> {
        let bytes = self.get(blob_hash)?;
        String::from_utf8(bytes)
            .map_err(|e| DbError::Corruption(format!("blob UTF-8 decode error: {e}")))
    }
}

#[derive(Debug, Clone)]
struct MerkleNode {
    parent: Option<[u8; 32]>,
    depth: u32,
    role_id: u32,
    content_blob: [u8; 32],
    raw_len: u32,
    token_est: u32,
    ref_count: u64,
}

#[derive(Debug, Clone)]
struct StoredVector {
    dim: u32,
    norm: f32,
    min_val: f32,
    scale: f32,
    sq8: Vec<u8>,
    sign_bits: Vec<u64>,
    exact_f32: Option<Vec<f32>>,
    ref_count: u64,
}

impl StoredVector {
    fn encode(vector: &[f32], store_exact_f32: bool) -> Self {
        let dim = vector.len() as u32;
        let mut norm_sq = 0.0f64;
        let mut min_v = f32::INFINITY;
        let mut max_v = f32::NEG_INFINITY;
        for &v in vector {
            norm_sq += (v as f64) * (v as f64);
            if v < min_v {
                min_v = v;
            }
            if v > max_v {
                max_v = v;
            }
        }
        let norm = norm_sq.sqrt() as f32;
        let range = max_v - min_v;
        let scale = if range > 0.0 { range / 255.0 } else { 0.0 };
        let inv_scale = if scale > 0.0 { 1.0 / scale } else { 0.0 };

        let mut sq8 = Vec::with_capacity(vector.len());
        let mut sign_bits = vec![0u64; vector.len().div_ceil(64)];
        for (i, &v) in vector.iter().enumerate() {
            if v >= 0.0 {
                sign_bits[i >> 6] |= 1u64 << (i & 63);
            }
            let q = if inv_scale > 0.0 {
                ((v - min_v) * inv_scale).round().clamp(0.0, 255.0) as u8
            } else {
                0u8
            };
            sq8.push(q);
        }

        Self {
            dim,
            norm,
            min_val: min_v,
            scale,
            sq8,
            sign_bits,
            exact_f32: if store_exact_f32 {
                Some(vector.to_vec())
            } else {
                None
            },
            ref_count: 1,
        }
    }

    fn stored_bytes(&self) -> usize {
        self.sq8.len()
            + self.sign_bits.len() * 8
            + 12
            + self.exact_f32.as_ref().map_or(0, |v| v.len() * 4)
    }

    fn decode_f32(&self) -> Vec<f32> {
        if let Some(ref exact) = self.exact_f32 {
            return exact.clone();
        }
        let min_v = self.min_val;
        let scale = self.scale;
        self.sq8
            .iter()
            .map(|&q| min_v + (q as f32) * scale)
            .collect()
    }

    fn score(&self, query: &[f32], query_norm: f32, metric: EdgeDistanceMetric) -> f64 {
        if let Some(ref exact) = self.exact_f32 {
            return score_f32_slices(exact, self.norm, query, query_norm, metric);
        }
        let min_v = self.min_val as f64;
        let scale = self.scale as f64;
        match metric {
            EdgeDistanceMetric::Cosine => {
                if query_norm <= 0.0 || self.norm <= 0.0 {
                    return 0.0;
                }
                let mut dot = 0.0f64;
                let mut v_norm_sq = 0.0f64;
                for (&q_byte, &qv) in self.sq8.iter().zip(query.iter()) {
                    let v = min_v + (q_byte as f64) * scale;
                    dot += v * (qv as f64);
                    v_norm_sq += v * v;
                }
                let denom = v_norm_sq.sqrt() * (query_norm as f64);
                if denom > 0.0 {
                    (dot / denom).clamp(-1.0, 1.0)
                } else {
                    0.0
                }
            }
            EdgeDistanceMetric::Dot => {
                let mut dot = 0.0f64;
                for (&q_byte, &qv) in self.sq8.iter().zip(query.iter()) {
                    let v = min_v + (q_byte as f64) * scale;
                    dot += v * (qv as f64);
                }
                dot
            }
            EdgeDistanceMetric::L2 => {
                let mut dist_sq = 0.0f64;
                for (&q_byte, &qv) in self.sq8.iter().zip(query.iter()) {
                    let diff = (min_v + (q_byte as f64) * scale) - (qv as f64);
                    dist_sq += diff * diff;
                }
                -dist_sq.sqrt()
            }
        }
    }
}

fn score_f32_slices(
    v: &[f32],
    v_norm: f32,
    q: &[f32],
    q_norm: f32,
    metric: EdgeDistanceMetric,
) -> f64 {
    match metric {
        EdgeDistanceMetric::Cosine => {
            if v_norm <= 0.0 || q_norm <= 0.0 {
                return 0.0;
            }
            let mut dot = 0.0f64;
            for (&a, &b) in v.iter().zip(q.iter()) {
                dot += (a as f64) * (b as f64);
            }
            (dot / ((v_norm as f64) * (q_norm as f64))).clamp(-1.0, 1.0)
        }
        EdgeDistanceMetric::Dot => {
            let mut dot = 0.0f64;
            for (&a, &b) in v.iter().zip(q.iter()) {
                dot += (a as f64) * (b as f64);
            }
            dot
        }
        EdgeDistanceMetric::L2 => {
            let mut dist_sq = 0.0f64;
            for (&a, &b) in v.iter().zip(q.iter()) {
                let d = (a as f64) - (b as f64);
                dist_sq += d * d;
            }
            -dist_sq.sqrt()
        }
    }
}

fn hash_f32_slice(vec: &[f32]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(&(vec.len() as u32).to_le_bytes());
    for &v in vec {
        // Normalize -0.0 to +0.0 for deterministic content addressing
        let bits = if v == 0.0 { 0u32 } else { v.to_bits() };
        h.update(&bits.to_le_bytes());
    }
    h.finalize()
}

fn compute_sign_bits(vec: &[f32]) -> Vec<u64> {
    let mut bits = vec![0u64; vec.len().div_ceil(64)];
    for (i, &v) in vec.iter().enumerate() {
        if v >= 0.0 {
            bits[i >> 6] |= 1u64 << (i & 63);
        }
    }
    bits
}

#[inline]
fn hamming_distance(a: &[u64], b: &[u64]) -> u32 {
    let mut d = 0u32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        d += (x ^ y).count_ones();
    }
    d
}

#[derive(Debug, Clone, Default)]
struct VectorPool {
    vectors: HashMap<[u8; 32], StoredVector>,
    total_refs: u64,
    logical_bytes: u64,
    stored_bytes: u64,
}

impl VectorPool {
    fn intern(&mut self, vec: &[f32], store_exact_f32: bool) -> [u8; 32] {
        let h = hash_f32_slice(vec);
        self.total_refs += 1;
        self.logical_bytes += (vec.len() * 4) as u64;
        if let Some(existing) = self.vectors.get_mut(&h) {
            existing.ref_count += 1;
            if store_exact_f32 && existing.exact_f32.is_none() {
                existing.exact_f32 = Some(vec.to_vec());
                self.stored_bytes += (vec.len() * 4) as u64;
            }
            return h;
        }
        let sv = StoredVector::encode(vec, store_exact_f32);
        self.stored_bytes += sv.stored_bytes() as u64;
        self.vectors.insert(h, sv);
        h
    }

    fn get(&self, hash: &[u8; 32]) -> Option<&StoredVector> {
        self.vectors.get(hash)
    }
}

struct ChosenFrameDelta {
    base_hash: [u8; 32],
    xor_buf: Vec<u8>,
    delta_lz4: Vec<u8>,
    chain_depth: u16,
}

struct InternChainResult {
    head: [u8; 32],
    reused_prefix_turns: usize,
    new_nodes: usize,
    logical_bytes: u64,
    physical_added: u64,
    kv_cache_reuse_ratio: f64,
    prefix_head: Option<[u8; 32]>,
    prefix_len: usize,
}

type WalMessageTail<'a> = Option<(Option<[u8; 32]>, &'a [(String, String)])>;

#[derive(Debug, Clone)]
enum FrameEncoding {
    Full {
        blob_hash: [u8; 32],
    },
    XorDelta {
        base_hash: [u8; 32],
        delta_blob: [u8; 32],
        chain_depth: u16,
    },
}

#[derive(Debug, Clone)]
struct FrameEntry {
    raw_len: u32,
    width: u32,
    height: u32,
    format_id: u32,
    encoding: FrameEncoding,
    ref_count: u64,
}

#[derive(Debug, Clone)]
struct InternalSpan {
    span_id: String,
    trace_id_str: u32,
    parent_span_id: Option<String>,
    name_id: u32,
    kind_id: u32,
    model_id: Option<u32>,
    tool_name_id: Option<u32>,
    tool_args_blob: Option<[u8; 32]>,
    tool_result_blob: Option<[u8; 32]>,
    status_id: u32,
    error_blob: Option<[u8; 32]>,
    timestamp_ms: u64,
    latency_ms: f64,
    input_tokens: u64,
    output_tokens: u64,
    cost_usd: f64,
    prompt_head_hash: Option<[u8; 32]>,
    output_blob: Option<[u8; 32]>,
    attrs_blob: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
struct InternalVectorDoc {
    id: String,
    namespace_id: u32,
    vec_hash: [u8; 32],
    text_blob: Option<[u8; 32]>,
    metadata_blob: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
struct InternalMemory {
    id: String,
    user_id_str: u32,
    content_blob: [u8; 32],
    vec_hash: Option<[u8; 32]>,
    valid_from_ms: u64,
    valid_until_ms: Option<u64>,
    ingested_at_ms: u64,
    importance: f32,
}

#[derive(Debug, Clone)]
struct InternalMemoryEdge {
    from_id: String,
    relation_id: u32,
    to_id: String,
}

#[derive(Debug, Clone)]
struct CompressedSensorFrame {
    episode_id_str: u32,
    modality_id: u32,
    timestamp_ms: u64,
    dim: u32,
    is_keyframe: bool,
    encoded: Vec<u8>,
    mean: f32,
    min_val: f32,
    max_val: f32,
}

// Lossless float-XOR + zero-run RLE encoder/decoder for smooth robotics telemetry.
fn encode_sensor_values(values: &[f32], prev: Option<&[f32]>) -> (bool, Vec<u8>) {
    let is_delta = prev.is_some_and(|p| p.len() == values.len());
    let mut out = Vec::with_capacity(values.len() + 8);
    if !is_delta {
        for &v in values {
            out.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        return (true, out);
    }
    let prev_slice = prev.unwrap();
    let mut i = 0usize;
    while i < values.len() {
        let x = values[i].to_bits() ^ prev_slice[i].to_bits();
        if x == 0 {
            let mut run = 1u64;
            while i + (run as usize) < values.len()
                && (values[i + (run as usize)].to_bits()
                    ^ prev_slice[i + (run as usize)].to_bits())
                    == 0
            {
                run += 1;
            }
            out.push(0u8);
            varint::encode_u64(run, &mut out);
            i += run as usize;
        } else if x <= 0xFF {
            out.push(1u8);
            out.push(x as u8);
            i += 1;
        } else if x <= 0xFFFF {
            out.push(2u8);
            out.extend_from_slice(&(x as u16).to_le_bytes());
            i += 1;
        } else if x <= 0x00FF_FFFF {
            out.push(3u8);
            let b = x.to_le_bytes();
            out.extend_from_slice(&b[..3]);
            i += 1;
        } else {
            out.push(4u8);
            out.extend_from_slice(&x.to_le_bytes());
            i += 1;
        }
    }
    // Only keep delta if smaller than raw keyframe!
    if out.len() < values.len() * 4 {
        (false, out)
    } else {
        let mut raw = Vec::with_capacity(values.len() * 4);
        for &v in values {
            raw.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        (true, raw)
    }
}

fn decode_sensor_values(
    is_keyframe: bool,
    dim: usize,
    encoded: &[u8],
    prev: Option<&[f32]>,
) -> Result<Vec<f32>> {
    if is_keyframe {
        let expected_len = dim
            .checked_mul(4)
            .ok_or_else(|| DbError::Corruption("sensor keyframe dimension overflow".into()))?;
        if encoded.len() != expected_len {
            return Err(DbError::Corruption("sensor keyframe length mismatch".into()));
        }
        let mut out = Vec::with_capacity(dim);
        for chunk in encoded.as_chunks::<4>().0 {
            let bits = u32::from_le_bytes(*chunk);
            out.push(f32::from_bits(bits));
        }
        return Ok(out);
    }
    let prev_slice = prev.ok_or_else(|| {
        DbError::Corruption("sensor delta frame missing prior stream state".into())
    })?;
    if prev_slice.len() != dim {
        return Err(DbError::Corruption("sensor delta dimension mismatch".into()));
    }
    let mut out = Vec::with_capacity(dim);
    let mut pos = 0usize;
    let mut idx = 0usize;
    while idx < dim {
        if pos >= encoded.len() {
            return Err(DbError::Corruption("truncated sensor delta stream".into()));
        }
        let tag = encoded[pos];
        pos += 1;
        match tag {
            0 => {
                let run_u64 = varint::decode_u64(encoded, &mut pos)?;
                if run_u64 == 0 {
                    return Err(DbError::Corruption("zero-length sensor RLE run".into()));
                }
                let run = usize::try_from(run_u64)
                    .map_err(|_| DbError::Corruption("sensor RLE run overflow".into()))?;
                if idx.checked_add(run).is_none_or(|end| end > dim) {
                    return Err(DbError::Corruption("sensor RLE run exceeds frame dim".into()));
                }
                for _ in 0..run {
                    out.push(prev_slice[idx]);
                    idx += 1;
                }
            }
            1 => {
                if pos >= encoded.len() {
                    return Err(DbError::Corruption("truncated sensor delta tag 1".into()));
                }
                let x = encoded[pos] as u32;
                pos += 1;
                out.push(f32::from_bits(prev_slice[idx].to_bits() ^ x));
                idx += 1;
            }
            2 => {
                if pos.checked_add(2).is_none_or(|end| end > encoded.len()) {
                    return Err(DbError::Corruption("truncated sensor delta tag 2".into()));
                }
                let x = u16::from_le_bytes([encoded[pos], encoded[pos + 1]]) as u32;
                pos += 2;
                out.push(f32::from_bits(prev_slice[idx].to_bits() ^ x));
                idx += 1;
            }
            3 => {
                if pos.checked_add(3).is_none_or(|end| end > encoded.len()) {
                    return Err(DbError::Corruption("truncated sensor delta tag 3".into()));
                }
                let x = u32::from_le_bytes([encoded[pos], encoded[pos + 1], encoded[pos + 2], 0]);
                pos += 3;
                out.push(f32::from_bits(prev_slice[idx].to_bits() ^ x));
                idx += 1;
            }
            4 => {
                if pos.checked_add(4).is_none_or(|end| end > encoded.len()) {
                    return Err(DbError::Corruption("truncated sensor delta tag 4".into()));
                }
                let x = u32::from_le_bytes([
                    encoded[pos],
                    encoded[pos + 1],
                    encoded[pos + 2],
                    encoded[pos + 3],
                ]);
                pos += 4;
                out.push(f32::from_bits(prev_slice[idx].to_bits() ^ x));
                idx += 1;
            }
            _ => return Err(DbError::Corruption(format!("unknown sensor delta tag {tag}"))),
        }
    }
    Ok(out)
}

// ── BM25 Full-Text Index ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Bm25Doc {
    external_id: String,
    kind: &'static str,
    namespace: String,
    text_preview: String,
    length: u32,
    active: bool,
}

#[derive(Debug, Clone, Default)]
struct Bm25Index {
    docs: Vec<Bm25Doc>,
    key_to_doc: HashMap<String, u32>,
    postings: HashMap<String, Vec<(u32, u32)>>,
    active_docs: u64,
    total_doc_len: u64,
}

fn tokenize_text(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            for lc in ch.to_lowercase() {
                if cur.len() < 64 {
                    cur.push(lc);
                }
            }
        } else if !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

impl Bm25Index {
    fn index_doc(&mut self, key: String, external_id: String, kind: &'static str, namespace: String, text: &str) {
        if let Some(&old_id) = self.key_to_doc.get(&key)
            && let Some(old) = self.docs.get_mut(old_id as usize)
            && old.active
        {
            old.active = false;
            self.active_docs = self.active_docs.saturating_sub(1);
            self.total_doc_len = self.total_doc_len.saturating_sub(old.length as u64);
        }

        let tokens = tokenize_text(text);
        let len = tokens.len() as u32;
        let doc_id = self.docs.len() as u32;
        let preview = if text.len() > 256 {
            let mut end = 256;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            text[..end].to_string()
        } else {
            text.to_string()
        };

        self.docs.push(Bm25Doc {
            external_id,
            kind,
            namespace,
            text_preview: preview,
            length: len,
            active: true,
        });
        self.key_to_doc.insert(key, doc_id);
        self.active_docs += 1;
        self.total_doc_len += len as u64;

        let mut tf_map: HashMap<String, u32> = HashMap::new();
        for tok in tokens {
            *tf_map.entry(tok).or_insert(0) += 1;
        }
        for (term, tf) in tf_map {
            self.postings.entry(term).or_default().push((doc_id, tf));
        }
    }

    fn search(
        &self,
        query: &str,
        namespace: Option<&str>,
        kind_filter: Option<&str>,
        top_k: usize,
    ) -> Vec<(String, &'static str, String, f64, String)> {
        if top_k == 0 || self.active_docs == 0 {
            return Vec::new();
        }
        let terms = tokenize_text(query);
        if terms.is_empty() {
            return Vec::new();
        }
        let n = self.active_docs as f64;
        let avgdl = (self.total_doc_len as f64 / n).max(1.0);
        const K1: f64 = 1.2;
        const B: f64 = 0.75;

        let mut scores: HashMap<u32, f64> = HashMap::new();
        for term in &terms {
            let Some(plist) = self.postings.get(term) else {
                continue;
            };
            let df = plist
                .iter()
                .filter(|(did, _)| self.docs[*did as usize].active)
                .count() as f64;
            if df <= 0.0 {
                continue;
            }
            let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
            for &(doc_id, tf) in plist {
                let doc = &self.docs[doc_id as usize];
                if !doc.active {
                    continue;
                }
                if let Some(ns) = namespace
                    && doc.namespace != ns
                {
                    continue;
                }
                if let Some(kf) = kind_filter
                    && doc.kind != kf
                {
                    continue;
                }
                let tf_f = tf as f64;
                let dl = doc.length as f64;
                let num = tf_f * (K1 + 1.0);
                let den = tf_f + K1 * (1.0 - B + B * (dl / avgdl));
                *scores.entry(doc_id).or_insert(0.0) += idf * (num / den);
            }
        }

        let mut ranked: Vec<(u32, f64)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| self.docs[a.0 as usize].external_id.cmp(&self.docs[b.0 as usize].external_id))
        });
        ranked.truncate(top_k);
        ranked
            .into_iter()
            .map(|(doc_id, score)| {
                let d = &self.docs[doc_id as usize];
                (
                    d.external_id.clone(),
                    d.kind,
                    d.namespace.clone(),
                    score,
                    d.text_preview.clone(),
                )
            })
            .collect()
    }
}

// ── TrajectEdgeDb Main Struct ────────────────────────────────────────────────────────────────────

/// Ultra-compact pure-Rust Local-AI database with universal content-addressed deduplication.
#[derive(Debug, Clone)]
pub struct TrajectEdgeDb {
    next_seq: u64,
    store_exact_f32: bool,
    max_sensor_frames: usize,

    // Universal deduplication pools
    strings: StringPool,
    chunks: ChunkPool,
    vector_pool: VectorPool,

    // Merkle-DAG conversation turns & KV-cache tracking
    merkle_nodes: HashMap<[u8; 32], MerkleNode>,
    total_conversations: u64,
    total_turns_ingested: u64,
    reused_prefix_turns: u64,
    merkle_logical_bytes: u64,
    merkle_physical_bytes: u64,
    trace_last_kv: HashMap<String, (usize, f64)>,
    cache_bust_cliffs: Vec<EdgeCacheBustCliff>,

    // Primary entity stores
    spans: Vec<InternalSpan>,
    trace_spans: HashMap<String, Vec<usize>>,
    vectors: BTreeMap<String, InternalVectorDoc>,
    memories: BTreeMap<String, InternalMemory>,
    memory_edges: Vec<InternalMemoryEdge>,

    // Temporal frame-delta store
    frames: HashMap<[u8; 32], FrameEntry>,
    frame_logical_bytes: u64,
    frame_stored_bytes: u64,

    // Bounded robotics sensor ring with lossless temporal float-XOR + RLE
    sensor_frames: VecDeque<CompressedSensorFrame>,
    sensor_last_state: HashMap<(u32, u32), (Vec<f32>, u32)>,
    sensor_oldest_state: HashMap<(u32, u32), Vec<f32>>,
    sensor_logical_bytes: u64,
    sensor_stored_bytes: u64,

    // Derived full-text BM25 index (rebuilt cleanly on load)
    bm25: Bm25Index,

    // Crash-safe append-only micro-WAL (in-memory stream on WASM + optional file on native)
    wal_enabled: bool,
    wal_sync: bool,
    wal_checkpoint_threshold_bytes: usize,
    wal_seq: u64,
    checkpoint_wal_seq: u64,
    wal_buf: Vec<u8>,
    wal_frames_since_checkpoint: u64,
    wal_bytes_since_checkpoint: u64,
    wal_total_checkpoints: u64,
    wal_recovered_frames: u64,
    wal_truncated_tail_bytes: u64,
    wal_last_error: Option<String>,
    wal_replaying: bool,
    #[cfg(not(target_arch = "wasm32"))]
    native_wal: Option<NativeWalState>,
}

impl Default for TrajectEdgeDb {
    fn default() -> Self {
        Self::new()
    }
}

impl TrajectEdgeDb {
    pub fn new() -> Self {
        Self {
            next_seq: 1,
            store_exact_f32: false,
            max_sensor_frames: DEFAULT_MAX_SENSOR_FRAMES,
            strings: StringPool::default(),
            chunks: ChunkPool::default(),
            vector_pool: VectorPool::default(),
            merkle_nodes: HashMap::new(),
            total_conversations: 0,
            total_turns_ingested: 0,
            reused_prefix_turns: 0,
            merkle_logical_bytes: 0,
            merkle_physical_bytes: 0,
            trace_last_kv: HashMap::new(),
            cache_bust_cliffs: Vec::new(),
            spans: Vec::new(),
            trace_spans: HashMap::new(),
            vectors: BTreeMap::new(),
            memories: BTreeMap::new(),
            memory_edges: Vec::new(),
            frames: HashMap::new(),
            frame_logical_bytes: 0,
            frame_stored_bytes: 0,
            sensor_frames: VecDeque::new(),
            sensor_last_state: HashMap::new(),
            sensor_oldest_state: HashMap::new(),
            sensor_logical_bytes: 0,
            sensor_stored_bytes: 0,
            bm25: Bm25Index::default(),
            wal_enabled: false,
            wal_sync: false,
            wal_checkpoint_threshold_bytes: DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES,
            wal_seq: 0,
            checkpoint_wal_seq: 0,
            wal_buf: Vec::new(),
            wal_frames_since_checkpoint: 0,
            wal_bytes_since_checkpoint: 0,
            wal_total_checkpoints: 0,
            wal_recovered_frames: 0,
            wal_truncated_tail_bytes: 0,
            wal_last_error: None,
            wal_replaying: false,
            #[cfg(not(target_arch = "wasm32"))]
            native_wal: None,
        }
    }

    /// Enable/disable storing raw `f32` vectors alongside compact 4x-smaller SQ8 vectors.
    pub fn set_store_exact_f32(&mut self, enabled: bool) {
        self.store_exact_f32 = enabled;
    }

    /// Configure the bounded capacity for the robotics sensor telemetry ring buffer.
    pub fn set_max_sensor_frames(&mut self, max_frames: usize) {
        self.max_sensor_frames = max_frames;
        while self.sensor_frames.len() > self.max_sensor_frames {
            self.evict_oldest_sensor_frame();
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq += 1;
        s
    }

    fn current_timestamp_ms(&mut self, provided: u64) -> u64 {
        if provided > 0 {
            return provided;
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or_else(|_| self.alloc_seq())
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.alloc_seq()
        }
    }

    fn intern_optional_text(&mut self, text: Option<&str>) -> Option<[u8; 32]> {
        text.filter(|s| !s.is_empty()).map(|s| self.chunks.put(s.as_bytes()).0)
    }

    fn intern_attrs(&mut self, attrs: &BTreeMap<String, JsonValue>) -> Option<[u8; 32]> {
        if attrs.is_empty() {
            return None;
        }
        // Intern all attribute keys and short string values into StringPool so metadata stats reflect reuse
        for (k, v) in attrs {
            self.strings.intern(k);
            if let JsonValue::String(s) = v
                && s.len() <= 128
            {
                self.strings.intern(s);
            }
        }
        let canonical = JsonValue::Object(attrs.clone()).to_canonical_string();
        Some(self.chunks.put(canonical.as_bytes()).0)
    }

    fn resolve_attrs(&self, blob: Option<[u8; 32]>) -> BTreeMap<String, JsonValue> {
        let Some(h) = blob else {
            return BTreeMap::new();
        };
        let Ok(s) = self.chunks.get_string(&h) else {
            return BTreeMap::new();
        };
        match json::parse(&s) {
            Ok(JsonValue::Object(m)) => m,
            _ => BTreeMap::new(),
        }
    }

    // ── 1. Universal Content-Addressed Blobs (FastCDC + BLAKE3 + LZ4) ────────────────────────────

    /// Store arbitrary binary or text bytes in the universal FastCDC + BLAKE3 + LZ4 chunk pool.
    /// Returns the 64-char hex BLAKE3 hash of the full logical payload.
    pub fn put_blob(&mut self, bytes: &[u8]) -> String {
        let should_wal = self.wal_enabled && !self.wal_replaying;
        let existed = should_wal && self.chunks.blobs.contains_key(&blake3::hash(bytes));
        let (h, _) = self.chunks.put(bytes);
        if should_wal {
            let mut p = Vec::with_capacity(if existed { 33 } else { bytes.len().min(4096) + 16 });
            if existed {
                p.push(0u8);
                p.extend_from_slice(&h);
            } else {
                p.push(1u8);
                varint::encode_u64(bytes.len() as u64, &mut p);
                let comp = lz4::compress(bytes);
                write_bytes(&mut p, &comp);
            }
            let _ = self.append_wal_frame(WAL_OP_PUT_BLOB, &p);
        }
        hex_encode(&h)
    }

    /// Reconstruct exact original bytes for a blob hash stored via `put_blob`.
    pub fn get_blob(&self, hash_hex: &str) -> Result<Vec<u8>> {
        let h = parse_hash32(hash_hex)?;
        self.chunks.get(&h)
    }

    // ── 2. Temporal Frame-Delta Deduplication (Screenshots / Camera Frames) ──────────────────────

    /// Store a GUI screenshot or robotics camera frame, optionally delta-encoded via XOR + LZ4
    /// against `prev_frame_hash` when smaller than full storage. Returns 64-char hex BLAKE3 hash.
    pub fn put_frame(
        &mut self,
        bytes: &[u8],
        prev_frame_hash: Option<&str>,
        width: u32,
        height: u32,
        format: &str,
    ) -> Result<String> {
        let frame_hash = blake3::hash(bytes);
        let format_id = self.strings.intern(format);
        self.frame_logical_bytes += bytes.len() as u64;

        if let Some(existing) = self.frames.get_mut(&frame_hash) {
            existing.ref_count += 1;
            if self.wal_enabled && !self.wal_replaying {
                let mut p = Vec::with_capacity(40 + format.len());
                p.push(0u8);
                p.extend_from_slice(&frame_hash);
                write_str(&mut p, format);
                self.append_wal_frame(WAL_OP_PUT_FRAME, &p)?;
            }
            return Ok(hex_encode(&frame_hash));
        }

        let direct_lz4 = lz4::compress(bytes);
        let direct_lz4_len = direct_lz4.len();
        let mut chosen_delta: Option<ChosenFrameDelta> = None;

        if let Some(prev_hex) = prev_frame_hash
            && let Ok(prev_h) = parse_hash32(prev_hex)
            && let Some(prev_entry) = self.frames.get(&prev_h)
        {
            let prev_depth = match prev_entry.encoding {
                FrameEncoding::Full { .. } => 0,
                FrameEncoding::XorDelta { chain_depth, .. } => chain_depth,
            };
            if prev_entry.raw_len as usize == bytes.len()
                && prev_depth < MAX_FRAME_DELTA_CHAIN
                && let Ok(prev_bytes) = self.reconstruct_frame_bytes(&prev_h)
            {
                let mut xor_buf = Vec::with_capacity(bytes.len());
                for (&a, &b) in bytes.iter().zip(prev_bytes.iter()) {
                    xor_buf.push(a ^ b);
                }
                let delta_lz4 = lz4::compress(&xor_buf);
                if delta_lz4.len() < direct_lz4_len {
                    chosen_delta = Some(ChosenFrameDelta {
                        base_hash: prev_h,
                        xor_buf,
                        delta_lz4,
                        chain_depth: prev_depth + 1,
                    });
                }
            }
        }

        let wal_frame_payload = if self.wal_enabled && !self.wal_replaying {
            let mut p = Vec::new();
            if let Some(ref d) = chosen_delta {
                p.push(2u8);
                p.extend_from_slice(&d.base_hash);
                varint::encode_u64(width as u64, &mut p);
                varint::encode_u64(height as u64, &mut p);
                write_str(&mut p, format);
                varint::encode_u64(bytes.len() as u64, &mut p);
                write_bytes(&mut p, &d.delta_lz4);
            } else {
                p.push(1u8);
                varint::encode_u64(width as u64, &mut p);
                varint::encode_u64(height as u64, &mut p);
                write_str(&mut p, format);
                varint::encode_u64(bytes.len() as u64, &mut p);
                write_bytes(&mut p, &direct_lz4);
            }
            Some(p)
        } else {
            None
        };

        let encoding = if let Some(d) = chosen_delta {
            let (delta_blob, added) = self.chunks.put(&d.xor_buf);
            self.frame_stored_bytes += added;
            FrameEncoding::XorDelta {
                base_hash: d.base_hash,
                delta_blob,
                chain_depth: d.chain_depth,
            }
        } else {
            let (blob_hash, added) = self.chunks.put(bytes);
            self.frame_stored_bytes += added;
            FrameEncoding::Full { blob_hash }
        };

        self.frames.insert(
            frame_hash,
            FrameEntry {
                raw_len: bytes.len() as u32,
                width,
                height,
                format_id,
                encoding,
                ref_count: 1,
            },
        );
        if let Some(p) = wal_frame_payload {
            self.append_wal_frame(WAL_OP_PUT_FRAME, &p)?;
        }
        Ok(hex_encode(&frame_hash))
    }

    /// Reconstruct exact lossless bytes for a stored screen/camera frame.
    pub fn get_frame(&self, hash_hex: &str) -> Result<Vec<u8>> {
        let h = parse_hash32(hash_hex)?;
        self.reconstruct_frame_bytes(&h)
    }

    fn reconstruct_frame_bytes(&self, target: &[u8; 32]) -> Result<Vec<u8>> {
        let mut deltas: Vec<[u8; 32]> = Vec::new();
        let mut curr = *target;
        let expected_len = self
            .frames
            .get(&curr)
            .ok_or_else(|| DbError::NotFound(format!("frame {} not found", hex_encode(target))))?
            .raw_len as usize;

        let base_blob = loop {
            if deltas.len() > (MAX_FRAME_DELTA_CHAIN as usize) + 2 {
                return Err(DbError::Corruption("frame delta cycle or depth exceeded".into()));
            }
            let entry = self.frames.get(&curr).ok_or_else(|| {
                DbError::Corruption(format!("missing base frame {}", hex_encode(&curr)))
            })?;
            match entry.encoding {
                FrameEncoding::Full { blob_hash } => break blob_hash,
                FrameEncoding::XorDelta {
                    base_hash,
                    delta_blob,
                    ..
                } => {
                    deltas.push(delta_blob);
                    curr = base_hash;
                }
            }
        };

        let mut buf = self.chunks.get(&base_blob)?;
        for delta_blob in deltas.into_iter().rev() {
            let delta = self.chunks.get(&delta_blob)?;
            if delta.len() != buf.len() {
                return Err(DbError::Corruption("frame XOR delta length mismatch".into()));
            }
            for (b, d) in buf.iter_mut().zip(delta.iter()) {
                *b ^= *d;
            }
        }
        if buf.len() != expected_len {
            return Err(DbError::Corruption("reconstructed frame length mismatch".into()));
        }
        Ok(buf)
    }

    // ── 3. Content-Addressed Merkle-DAG Prompt Prefix Deduplication ──────────────────────────────

    fn intern_message_chain(
        &mut self,
        trace_id: &str,
        span_id: &str,
        role_contents: &[(String, String)],
    ) -> InternChainResult {
        self.intern_message_turns_core(trace_id, span_id, None, 0, role_contents)
    }

    /// O(1)-tail Merkle replay helper: reuses an existing `prefix_head` chain without re-hashing
    /// or decompressing prior turns, then appends `tail_turns`.
    fn intern_message_chain_from_prefix(
        &mut self,
        trace_id: &str,
        span_id: &str,
        prefix_head: Option<[u8; 32]>,
        tail_turns: &[(String, String)],
    ) -> Result<([u8; 32], Option<String>)> {
        let mut prefix_hashes = Vec::new();
        let mut curr = prefix_head;
        while let Some(h) = curr {
            if prefix_hashes.len() >= 100_000 {
                return Err(DbError::Corruption("WAL Merkle prefix depth exceeded".into()));
            }
            let parent = self
                .merkle_nodes
                .get(&h)
                .ok_or_else(|| DbError::Corruption("WAL references unknown Merkle prefix".into()))?
                .parent;
            prefix_hashes.push(h);
            curr = parent;
        }
        let mut prefix_tok_est = 0u64;
        for h in &prefix_hashes {
            if let Some(node) = self.merkle_nodes.get_mut(h) {
                node.ref_count += 1;
                self.total_turns_ingested += 1;
                self.reused_prefix_turns += 1;
                self.merkle_logical_bytes += node.raw_len as u64;
                prefix_tok_est += node.token_est as u64;
            }
        }
        let ic = self.intern_message_turns_core(
            trace_id,
            span_id,
            prefix_head,
            prefix_hashes.len(),
            tail_turns,
        );
        if prefix_tok_est > 0
            && let Some(c) = self.cache_bust_cliffs.last_mut()
            && c.span_id == span_id
        {
            c.busted_tokens_est = c.busted_tokens_est.saturating_add(prefix_tok_est);
        }
        let last_snippet = if let Some((_, c)) = tail_turns.last() {
            Some(c.clone())
        } else if let Some(ph) = prefix_head {
            self.merkle_nodes
                .get(&ph)
                .and_then(|n| self.chunks.get_string(&n.content_blob).ok())
        } else {
            None
        };
        Ok((ic.head, last_snippet))
    }

    #[inline(never)]
    fn intern_message_turns_core(
        &mut self,
        trace_id: &str,
        span_id: &str,
        initial_parent: Option<[u8; 32]>,
        prefix_count: usize,
        turns: &[(String, String)],
    ) -> InternChainResult {
        self.total_conversations += 1;
        let total_turns = prefix_count + turns.len();
        let mut parent = initial_parent;
        let mut prefix_head = initial_parent;
        let mut prefix_len = prefix_count;
        let mut reused_prefix_turns = prefix_count;
        let mut contiguous_reused = prefix_count;
        let mut prefix_broken = false;
        let mut new_nodes = 0usize;
        let mut logical_bytes = 0u64;
        let mut physical_added = 0u64;
        let mut total_tokens_est = 0u64;

        for (offset, (role, content)) in turns.iter().enumerate() {
            let idx = prefix_count + offset;
            let node_hash = compute_merkle_node_hash(parent, role, content.as_bytes());

            let turn_raw_len = (role.len() + content.len()) as u64;
            let tok_est = (role.len() + content.len()).div_ceil(4) as u64;
            logical_bytes += turn_raw_len;
            total_tokens_est += tok_est;
            self.total_turns_ingested += 1;
            self.merkle_logical_bytes += turn_raw_len;

            if let Some(existing) = self.merkle_nodes.get_mut(&node_hash) {
                existing.ref_count += 1;
                reused_prefix_turns += 1;
                self.reused_prefix_turns += 1;
                if !prefix_broken {
                    contiguous_reused += 1;
                    prefix_head = Some(node_hash);
                    prefix_len = idx + 1;
                }
            } else {
                prefix_broken = true;
                new_nodes += 1;
                let role_id = self.strings.intern(role);
                let (content_blob, added) = self.chunks.put(content.as_bytes());
                physical_added += added;
                self.merkle_physical_bytes += added;
                self.merkle_nodes.insert(
                    node_hash,
                    MerkleNode {
                        parent,
                        depth: (idx + 1) as u32,
                        role_id,
                        content_blob,
                        raw_len: turn_raw_len.min(u32::MAX as u64) as u32,
                        token_est: tok_est.min(u32::MAX as u64) as u32,
                        ref_count: 1,
                    },
                );
            }
            parent = Some(node_hash);
        }

        let kv_cache_reuse_ratio = if total_turns == 0 {
            0.0
        } else {
            contiguous_reused as f64 / total_turns as f64
        };

        if let Some(&(prev_turns, prev_ratio)) = self.trace_last_kv.get(trace_id)
            && prev_turns >= 1
            && total_turns >= 2
            && (contiguous_reused == 0 || (prev_ratio >= 0.4 && prev_ratio - kv_cache_reuse_ratio >= 0.4))
        {
            self.cache_bust_cliffs.push(EdgeCacheBustCliff {
                trace_id: trace_id.to_string(),
                span_id: span_id.to_string(),
                turn_index: contiguous_reused,
                total_turns,
                previous_reuse_ratio: prev_ratio,
                current_reuse_ratio: kv_cache_reuse_ratio,
                busted_tokens_est: total_tokens_est,
            });
        }
        if total_turns > 0 {
            self.trace_last_kv
                .insert(trace_id.to_string(), (total_turns, kv_cache_reuse_ratio));
        }

        InternChainResult {
            head: parent.unwrap_or([0u8; 32]),
            reused_prefix_turns,
            new_nodes,
            logical_bytes,
            physical_added,
            kv_cache_reuse_ratio,
            prefix_head,
            prefix_len,
        }
    }

    /// Ingest a multi-turn conversation with BLAKE3 Merkle-DAG prefix deduplication and LZ4 chunking.
    pub fn ingest_messages(
        &mut self,
        trace_id: &str,
        role_contents: &[(String, String)],
        mut meta: EdgeSpanMeta,
    ) -> EdgeIngestResult {
        let seq = self.alloc_seq();
        let span_id = meta
            .span_id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("sp_{seq}"));
        let trace_id_eff = if trace_id.is_empty() {
            format!("tr_{seq}")
        } else {
            trace_id.to_string()
        };

        let ic = self.intern_message_chain(&trace_id_eff, &span_id, role_contents);
        let head_hex = if role_contents.is_empty() {
            String::new()
        } else {
            hex_encode(&ic.head)
        };

        let ts = self.current_timestamp_ms(meta.timestamp_ms);
        if meta.name.is_none() {
            meta.name = Some("llm.chat".into());
        }
        let wal_payload = if self.wal_enabled && !self.wal_replaying {
            let mut p = Vec::with_capacity(256);
            write_str(&mut p, &span_id);
            write_str(&mut p, &trace_id_eff);
            varint::encode_u64(ts, &mut p);
            write_opt_hash(&mut p, ic.prefix_head);
            let tail = &role_contents[ic.prefix_len..];
            varint::encode_u64(tail.len() as u64, &mut p);
            for (r, c) in tail {
                write_str(&mut p, r);
                write_str(&mut p, c);
            }
            encode_span_meta_wal(&mut p, &meta);
            Some(p)
        } else {
            None
        };

        let last_snip = role_contents.last().map(|(_, c)| c.clone());
        let prompt_h = if role_contents.is_empty() { None } else { Some(ic.head) };
        self.push_span_record(span_id.clone(), trace_id_eff.clone(), ts, meta, prompt_h, last_snip);

        if let Some(p) = wal_payload {
            let _ = self.append_wal_frame(WAL_OP_INGEST_MESSAGES, &p);
        }

        EdgeIngestResult {
            span_id,
            trace_id: trace_id_eff,
            head_hash: head_hex,
            total_turns: role_contents.len(),
            reused_prefix_turns: ic.reused_prefix_turns,
            new_nodes: ic.new_nodes,
            logical_bytes: ic.logical_bytes,
            physical_bytes_added: ic.physical_added,
            kv_cache_reuse_ratio: ic.kv_cache_reuse_ratio,
        }
    }

    /// Reconstruct the complete `(role, content)` conversation in `O(turns)` from a head Merkle hash.
    pub fn reconstruct_conversation(&self, head_hex: &str) -> Result<Vec<(String, String)>> {
        let mut curr = Some(parse_hash32(head_hex)?);
        let mut turns = Vec::new();
        let mut steps = 0usize;
        while let Some(h) = curr {
            steps += 1;
            if steps > 100_000 {
                return Err(DbError::Corruption("Merkle-DAG cycle or depth limit exceeded".into()));
            }
            let node = self.merkle_nodes.get(&h).ok_or_else(|| {
                DbError::NotFound(format!("Merkle node {} not found", hex_encode(&h)))
            })?;
            let role = self.strings.resolve(node.role_id).to_string();
            let content = self.chunks.get_string(&node.content_blob)?;
            turns.push((role, content));
            curr = node.parent;
        }
        turns.reverse();
        Ok(turns)
    }

    /// Compute exact KV-cache prefix reuse ratio and cache-bust cliffs with zero chunk decompression.
    pub fn kv_cache_stats(&self) -> EdgeKvCacheStats {
        let compression_dedup_ratio = if self.merkle_physical_bytes > 0 {
            self.merkle_logical_bytes as f64 / self.merkle_physical_bytes as f64
        } else {
            1.0
        };
        let kv_cache_reuse_ratio = if self.total_turns_ingested > 0 {
            self.reused_prefix_turns as f64 / self.total_turns_ingested as f64
        } else {
            0.0
        };
        EdgeKvCacheStats {
            total_conversations: self.total_conversations,
            total_merkle_nodes: self.merkle_nodes.len(),
            total_logical_bytes: self.merkle_logical_bytes,
            total_physical_bytes: self.merkle_physical_bytes,
            compression_dedup_ratio,
            total_turns_ingested: self.total_turns_ingested,
            reused_prefix_turns: self.reused_prefix_turns,
            kv_cache_reuse_ratio,
            cache_bust_cliffs: self.cache_bust_cliffs.clone(),
        }
    }

    // ── 4. Native Compact Vector Index (SQ8 / Exact f32 + 1-Bit Sign Prefilter) ──────────────────

    /// Insert or update a vector document. Identical embeddings are content-addressed and stored once;
    /// document texts are deduplicated through the universal FastCDC + BLAKE3 chunk pool and indexed in BM25.
    pub fn upsert_vector(
        &mut self,
        id: &str,
        namespace: &str,
        vector: &[f32],
        text: Option<&str>,
        metadata: BTreeMap<String, JsonValue>,
    ) -> Result<()> {
        if id.is_empty() {
            return Err(DbError::InvalidArgument("vector id must not be empty".into()));
        }
        validate_vector(vector)?;

        let namespace_id = self.strings.intern(namespace);
        let vec_hash = self.vector_pool.intern(vector, self.store_exact_f32);
        let text_blob = self.intern_optional_text(text);
        let metadata_blob = self.intern_attrs(&metadata);

        if let Some(t) = text
            && !t.is_empty()
        {
            self.bm25.index_doc(
                format!("vec:{id}"),
                id.to_string(),
                "vector",
                namespace.to_string(),
                t,
            );
        }

        self.vectors.insert(
            id.to_string(),
            InternalVectorDoc {
                id: id.to_string(),
                namespace_id,
                vec_hash,
                text_blob,
                metadata_blob,
            },
        );
        if self.wal_enabled && !self.wal_replaying {
            let mut p = Vec::with_capacity(64 + vector.len() * 4);
            write_str(&mut p, id);
            write_str(&mut p, namespace);
            write_f32_slice(&mut p, vector);
            write_opt_str(&mut p, text);
            if metadata.is_empty() {
                p.push(0u8);
            } else {
                p.push(1u8);
                write_str(&mut p, &JsonValue::Object(metadata).to_canonical_string());
            }
            self.append_wal_frame(WAL_OP_UPSERT_VECTOR, &p)?;
        }
        Ok(())
    }

    /// Cosine similarity vector search (1-bit sign Hamming prefilter for large sets + rerank).
    pub fn search_vectors(
        &self,
        query: &[f32],
        namespace: Option<&str>,
        top_k: usize,
    ) -> Vec<EdgeSearchHit> {
        self.search_vectors_with_metric(query, namespace, top_k, EdgeDistanceMetric::Cosine)
    }

    /// Vector search supporting Cosine, Dot, or L2 metric with zero NaN panics & deterministic tie-breaking.
    pub fn search_vectors_with_metric(
        &self,
        query: &[f32],
        namespace: Option<&str>,
        top_k: usize,
        metric: EdgeDistanceMetric,
    ) -> Vec<EdgeSearchHit> {
        if top_k == 0 || query.is_empty() || query.iter().any(|x| !x.is_finite()) {
            return Vec::new();
        }
        let q_norm = query
            .iter()
            .map(|&x| (x as f64) * (x as f64))
            .sum::<f64>()
            .sqrt() as f32;
        let dim = query.len() as u32;

        let mut candidates: Vec<(&InternalVectorDoc, &StoredVector)> = Vec::new();
        for doc in self.vectors.values() {
            if let Some(ns) = namespace
                && self.strings.resolve(doc.namespace_id) != ns
            {
                continue;
            }
            if let Some(sv) = self.vector_pool.get(&doc.vec_hash)
                && sv.dim == dim
            {
                candidates.push((doc, sv));
            }
        }
        if candidates.is_empty() {
            return Vec::new();
        }

        // Stage 1: 1-bit sign-quantized Hamming prefilter for high-dim / larger local indices
        let prefilter_threshold = (top_k.saturating_mul(8)).max(256);
        let rerank_pool: Vec<(&InternalVectorDoc, &StoredVector)> =
            if metric == EdgeDistanceMetric::Cosine
                && query.len() >= 16
                && candidates.len() > prefilter_threshold
            {
                let q_sign = compute_sign_bits(query);
                let mut coarse: Vec<(u32, usize)> = candidates
                    .iter()
                    .enumerate()
                    .map(|(idx, (_, sv))| (hamming_distance(&q_sign, &sv.sign_bits), idx))
                    .collect();
                let rerank_k = (top_k.saturating_mul(8)).max(64).min(coarse.len());
                coarse.select_nth_unstable_by_key(rerank_k - 1, |&(d, _)| d);
                coarse[..rerank_k]
                    .iter()
                    .map(|&(_, idx)| candidates[idx])
                    .collect()
            } else {
                candidates
            };

        // Stage 2: Exact (or high-precision SQ8) rerank
        let mut scored: Vec<(&InternalVectorDoc, f64)> = rerank_pool
            .into_iter()
            .map(|(doc, sv)| (doc, sv.score(query, q_norm, metric)))
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
        scored.truncate(top_k);

        scored
            .into_iter()
            .map(|(doc, score)| EdgeSearchHit {
                id: doc.id.clone(),
                kind: "vector".to_string(),
                namespace: self.strings.resolve(doc.namespace_id).to_string(),
                score,
                text: doc
                    .text_blob
                    .and_then(|h| self.chunks.get_string(&h).ok()),
                metadata: self.resolve_attrs(doc.metadata_blob),
            })
            .collect()
    }

    // ── 5. Native BM25 Full-Text & Reciprocal Rank Fusion (RRF) Hybrid Search ────────────────────

    /// Full-text BM25 search across indexed vector docs, spans, and memories.
    pub fn search_text(
        &self,
        query: &str,
        namespace: Option<&str>,
        top_k: usize,
    ) -> Vec<EdgeSearchHit> {
        self.bm25
            .search(query, namespace, None, top_k)
            .into_iter()
            .map(|(id, kind, ns, score, preview)| {
                let (full_text, metadata) = if kind == "vector" {
                    if let Some(vdoc) = self.vectors.get(&id) {
                        (
                            vdoc.text_blob
                                .and_then(|h| self.chunks.get_string(&h).ok())
                                .or(Some(preview)),
                            self.resolve_attrs(vdoc.metadata_blob),
                        )
                    } else {
                        (Some(preview), BTreeMap::new())
                    }
                } else {
                    (Some(preview), BTreeMap::new())
                };
                EdgeSearchHit {
                    id,
                    kind: kind.to_string(),
                    namespace: ns,
                    score,
                    text: full_text,
                    metadata,
                }
            })
            .collect()
    }

    /// Hybrid BM25 + Vector search fused via Reciprocal Rank Fusion (`1 / (60 + rank)`).
    pub fn hybrid_search(
        &self,
        query_text: &str,
        query_vec: Option<&[f32]>,
        namespace: Option<&str>,
        top_k: usize,
    ) -> Vec<EdgeSearchHit> {
        if top_k == 0 {
            return Vec::new();
        }
        let fanout = (top_k.saturating_mul(4)).max(32);
        let text_hits = if !query_text.trim().is_empty() {
            self.search_text(query_text, namespace, fanout)
        } else {
            Vec::new()
        };
        let vec_hits = if let Some(qv) = query_vec {
            self.search_vectors(qv, namespace, fanout)
        } else {
            Vec::new()
        };

        let mut fused: HashMap<String, EdgeSearchHit> = HashMap::new();
        for (rank, hit) in text_hits.into_iter().enumerate() {
            let rrf = 1.0 / (RRF_K + (rank + 1) as f64);
            fused
                .entry(hit.id.clone())
                .and_modify(|e| e.score += rrf)
                .or_insert(EdgeSearchHit {
                    score: rrf,
                    ..hit
                });
        }
        for (rank, hit) in vec_hits.into_iter().enumerate() {
            let rrf = 1.0 / (RRF_K + (rank + 1) as f64);
            fused
                .entry(hit.id.clone())
                .and_modify(|e| {
                    e.score += rrf;
                    if e.metadata.is_empty() && !hit.metadata.is_empty() {
                        e.metadata = hit.metadata.clone();
                    }
                    if e.text.is_none() && hit.text.is_some() {
                        e.text = hit.text.clone();
                    }
                })
                .or_insert(EdgeSearchHit {
                    score: rrf,
                    ..hit
                });
        }

        let mut results: Vec<EdgeSearchHit> = fused.into_values().collect();
        results.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
        results.truncate(top_k);
        results
    }

    // ── 6. Bi-Temporal Cognitive Agent Memory ────────────────────────────────────────────────────

    /// Store or update a bi-temporal agent memory fact (deduplicating content & embedding).
    pub fn remember(
        &mut self,
        id: &str,
        user_id: &str,
        content: &str,
        embedding: Option<Vec<f32>>,
        valid_from_ms: u64,
        importance: f32,
    ) -> Result<()> {
        let ingested_at_ms = self.current_timestamp_ms(valid_from_ms);
        self.remember_with_ingested_at(
            id,
            user_id,
            content,
            embedding,
            valid_from_ms,
            ingested_at_ms,
            importance,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn remember_with_ingested_at(
        &mut self,
        id: &str,
        user_id: &str,
        content: &str,
        embedding: Option<Vec<f32>>,
        valid_from_ms: u64,
        ingested_at_ms: u64,
        importance: f32,
    ) -> Result<()> {
        if id.is_empty() {
            return Err(DbError::InvalidArgument("memory id must not be empty".into()));
        }
        if user_id.is_empty() {
            return Err(DbError::InvalidArgument("user_id must not be empty".into()));
        }
        if !importance.is_finite() {
            return Err(DbError::InvalidArgument("importance must be finite".into()));
        }
        let vec_hash = if let Some(ref emb) = embedding {
            validate_vector(emb)?;
            Some(self.vector_pool.intern(emb, self.store_exact_f32))
        } else {
            None
        };

        let user_id_str = self.strings.intern(user_id);
        let (content_blob, _) = self.chunks.put(content.as_bytes());
        let clamped_importance = importance.clamp(0.0, 1.0);

        self.bm25.index_doc(
            format!("mem:{id}"),
            id.to_string(),
            "memory",
            format!("mem:{user_id}"),
            content,
        );

        self.memories.insert(
            id.to_string(),
            InternalMemory {
                id: id.to_string(),
                user_id_str,
                content_blob,
                vec_hash,
                valid_from_ms,
                valid_until_ms: None,
                ingested_at_ms,
                importance: clamped_importance,
            },
        );
        if self.wal_enabled && !self.wal_replaying {
            let mut p = Vec::with_capacity(64 + content.len());
            write_str(&mut p, id);
            write_str(&mut p, user_id);
            write_str(&mut p, content);
            if let Some(ref emb) = embedding {
                p.push(1u8);
                write_f32_slice(&mut p, emb);
            } else {
                p.push(0u8);
            }
            varint::encode_u64(valid_from_ms, &mut p);
            varint::encode_u64(ingested_at_ms, &mut p);
            p.extend_from_slice(&clamped_importance.to_le_bytes());
            self.append_wal_frame(WAL_OP_REMEMBER, &p)?;
        }
        Ok(())
    }

    /// Close a memory's valid-time window `[valid_from_ms, invalid_at_ms)`.
    pub fn invalidate_memory(&mut self, id: &str, invalid_at_ms: u64) -> bool {
        if let Some(mem) = self.memories.get_mut(id) {
            mem.valid_until_ms = Some(invalid_at_ms);
            if self.wal_enabled && !self.wal_replaying {
                let mut p = Vec::with_capacity(16 + id.len());
                write_str(&mut p, id);
                varint::encode_u64(invalid_at_ms, &mut p);
                let _ = self.append_wal_frame(WAL_OP_INVALIDATE_MEMORY, &p);
            }
            true
        } else {
            false
        }
    }

    /// Add a directed semantic knowledge-graph edge between two memories/entities.
    pub fn add_memory_edge(&mut self, from_id: &str, relation: &str, to_id: &str) {
        let _ = self.add_memory_edge_checked(from_id, relation, to_id);
    }

    fn add_memory_edge_checked(
        &mut self,
        from_id: &str,
        relation: &str,
        to_id: &str,
    ) -> Result<bool> {
        let relation_id = self.strings.intern(relation);
        let exists = self.memory_edges.iter().any(|e| {
            e.from_id == from_id && e.relation_id == relation_id && e.to_id == to_id
        });
        if !exists {
            self.memory_edges.push(InternalMemoryEdge {
                from_id: from_id.to_string(),
                relation_id,
                to_id: to_id.to_string(),
            });
            if self.wal_enabled && !self.wal_replaying {
                let mut p = Vec::with_capacity(16 + from_id.len() + relation.len() + to_id.len());
                write_str(&mut p, from_id);
                write_str(&mut p, relation);
                write_str(&mut p, to_id);
                self.append_wal_frame(WAL_OP_ADD_MEMORY_EDGE, &p)?;
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn memory_valid_at(mem: &InternalMemory, as_of_ms: Option<u64>) -> bool {
        match as_of_ms {
            Some(t) => mem.valid_from_ms <= t && mem.valid_until_ms.is_none_or(|end| t < end),
            None => mem.valid_until_ms.is_none(),
        }
    }

    /// Recall memories for `user_id` strictly within valid-time window `[valid_from_ms, valid_until_ms)`,
    /// fusing BM25 + vector cosine + importance and attaching 1-hop knowledge-graph neighbors.
    pub fn recall_memory(
        &self,
        user_id: &str,
        query_text: &str,
        query_vec: Option<&[f32]>,
        as_of_ms: Option<u64>,
        top_k: usize,
    ) -> Vec<EdgeMemoryHit> {
        if top_k == 0 {
            return Vec::new();
        }
        let valid_mems: Vec<&InternalMemory> = self
            .memories
            .values()
            .filter(|m| {
                self.strings.resolve(m.user_id_str) == user_id
                    && Self::memory_valid_at(m, as_of_ms)
            })
            .collect();
        if valid_mems.is_empty() {
            return Vec::new();
        }
        let valid_map: HashMap<&str, &InternalMemory> =
            valid_mems.iter().map(|m| (m.id.as_str(), *m)).collect();

        let has_text = !query_text.trim().is_empty();
        let valid_vec = query_vec.filter(|v| !v.is_empty() && v.iter().all(|x| x.is_finite()));

        let mut scores: HashMap<&str, f64> = HashMap::new();

        if has_text {
            let ns = format!("mem:{user_id}");
            let bm25_hits = self
                .bm25
                .search(query_text, Some(&ns), Some("memory"), valid_mems.len().max(32));
            let mut rank = 0usize;
            for (id, _, _, _, _) in bm25_hits {
                if let Some(&mem) = valid_map.get(id.as_str()) {
                    rank += 1;
                    *scores.entry(mem.id.as_str()).or_insert(0.0) += 1.0 / (RRF_K + rank as f64);
                }
            }
        }

        if let Some(qv) = valid_vec {
            let q_norm = qv
                .iter()
                .map(|&x| (x as f64) * (x as f64))
                .sum::<f64>()
                .sqrt() as f32;
            let mut vec_ranked: Vec<(&str, f64)> = Vec::new();
            for mem in &valid_mems {
                if let Some(vh) = mem.vec_hash
                    && let Some(sv) = self.vector_pool.get(&vh)
                    && sv.dim as usize == qv.len()
                {
                    let sim = sv.score(qv, q_norm, EdgeDistanceMetric::Cosine);
                    vec_ranked.push((mem.id.as_str(), sim));
                }
            }
            vec_ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
            for (rank, (id, _)) in vec_ranked.into_iter().enumerate() {
                *scores.entry(id).or_insert(0.0) += 1.0 / (RRF_K + (rank + 1) as f64);
            }
        }

        let mut ranked: Vec<(&InternalMemory, f64)> = if !has_text && valid_vec.is_none() {
            valid_mems
                .iter()
                .map(|m| (*m, m.importance as f64))
                .collect()
        } else {
            scores
                .into_iter()
                .filter_map(|(id, base)| {
                    let mem = valid_map.get(id)?;
                    let weighted = base * (0.7 + 0.6 * (mem.importance as f64));
                    Some((*mem, weighted))
                })
                .collect()
        };

        ranked.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| b.0.valid_from_ms.cmp(&a.0.valid_from_ms))
                .then_with(|| a.0.id.cmp(&b.0.id))
        });
        ranked.truncate(top_k);

        ranked
            .into_iter()
            .map(|(mem, score)| {
                let mut neighbors = Vec::new();
                for edge in &self.memory_edges {
                    if edge.from_id == mem.id {
                        let target_content = self
                            .memories
                            .get(&edge.to_id)
                            .filter(|tm| Self::memory_valid_at(tm, as_of_ms))
                            .and_then(|tm| self.chunks.get_string(&tm.content_blob).ok());
                        neighbors.push(EdgeMemoryNeighbor {
                            relation: self.strings.resolve(edge.relation_id).to_string(),
                            direction: "out".to_string(),
                            target_id: edge.to_id.clone(),
                            target_content,
                        });
                    } else if edge.to_id == mem.id {
                        let target_content = self
                            .memories
                            .get(&edge.from_id)
                            .filter(|tm| Self::memory_valid_at(tm, as_of_ms))
                            .and_then(|tm| self.chunks.get_string(&tm.content_blob).ok());
                        neighbors.push(EdgeMemoryNeighbor {
                            relation: self.strings.resolve(edge.relation_id).to_string(),
                            direction: "in".to_string(),
                            target_id: edge.from_id.clone(),
                            target_content,
                        });
                    }
                }
                EdgeMemoryHit {
                    id: mem.id.clone(),
                    user_id: user_id.to_string(),
                    content: self.chunks.get_string(&mem.content_blob).unwrap_or_default(),
                    score,
                    valid_from_ms: mem.valid_from_ms,
                    valid_until_ms: mem.valid_until_ms,
                    importance: mem.importance,
                    neighbors,
                }
            })
            .collect()
    }

    // ── 7. Span Ingest, Trajectory Matching, Loop Detector & Robotics Sensor Ring ────────────────

    /// Ingest an agent telemetry span. Automatically Merkle-deduplicates `messages`,
    /// FastCDC-deduplicates `tool_args`, `tool_result`, `output_text`, `error_message`,
    /// and interns all repeated metadata strings.
    pub fn ingest_span(&mut self, span: EdgeSpan) -> Result<()> {
        let seq = self.alloc_seq();
        let span_id = if span.span_id.is_empty() {
            format!("sp_{seq}")
        } else {
            span.span_id
        };
        let trace_id = if span.trace_id.is_empty() {
            format!("tr_{seq}")
        } else {
            span.trace_id
        };

        let mut prompt_head_hash = if let Some(ref hh) = span.prompt_head_hash {
            if hh.is_empty() {
                None
            } else {
                Some(parse_hash32(hh)?)
            }
        } else {
            None
        };

        let mut last_msg_snippet = None;
        let mut msg_wal_prefix: Option<(Option<[u8; 32]>, usize)> = None;
        if let Some(ref msgs) = span.messages
            && !msgs.is_empty()
        {
            let ic = self.intern_message_chain(&trace_id, &span_id, msgs);
            prompt_head_hash = Some(ic.head);
            last_msg_snippet = msgs.last().map(|(_, c)| c.clone());
            msg_wal_prefix = Some((ic.prefix_head, ic.prefix_len));
        }

        let ts = self.current_timestamp_ms(span.timestamp_ms);
        let meta = EdgeSpanMeta {
            span_id: Some(span_id.clone()),
            parent_span_id: span.parent_span_id,
            name: if span.name.is_empty() { None } else { Some(span.name) },
            kind: if span.kind.is_empty() { None } else { Some(span.kind) },
            model: span.model,
            tool_name: span.tool_name,
            tool_args: span.tool_args,
            tool_result: span.tool_result,
            status: if span.status.is_empty() { None } else { Some(span.status) },
            error_message: span.error_message,
            timestamp_ms: ts,
            latency_ms: span.latency_ms,
            input_tokens: span.input_tokens,
            output_tokens: span.output_tokens,
            cost_usd: span.cost_usd,
            output_text: span.output_text,
            attrs: span.attrs,
        };
        let wal_payload = if self.wal_enabled && !self.wal_replaying {
            let tail = match (&span.messages, msg_wal_prefix) {
                (Some(msgs), Some((ph, plen))) => Some((ph, &msgs[plen..])),
                _ => None,
            };
            Some(encode_wal_span_payload(&span_id, &trace_id, ts, &meta, tail, prompt_head_hash))
        } else {
            None
        };
        self.push_span_record(span_id, trace_id, ts, meta, prompt_head_hash, last_msg_snippet);
        if let Some(p) = wal_payload {
            self.append_wal_frame(WAL_OP_INGEST_SPAN, &p)?;
        }
        Ok(())
    }

    fn ordered_trace_spans(&self, trace_id: &str) -> Vec<&InternalSpan> {
        let Some(indices) = self.trace_spans.get(trace_id) else {
            return Vec::new();
        };
        let mut items: Vec<(usize, &InternalSpan)> = indices
            .iter()
            .filter_map(|&i| self.spans.get(i).map(|s| (i, s)))
            .collect();
        items.sort_by_key(|&(idx, s)| (s.timestamp_ms, idx));
        items.into_iter().map(|(_, s)| s).collect()
    }

    fn span_matches_step(&self, span: &InternalSpan, step: &str) -> bool {
        let s = step.trim();
        if s == "*" {
            return true;
        }
        let kind = self.strings.resolve(span.kind_id);
        let name = self.strings.resolve(span.name_id);
        let status = self.strings.resolve(span.status_id);
        let tool = span.tool_name_id.map(|id| self.strings.resolve(id));
        let model = span.model_id.map(|id| self.strings.resolve(id));

        if let Some((lhs, rhs)) = s.split_once(':') {
            let lhs_l = lhs.trim().to_ascii_lowercase();
            let rhs_t = rhs.trim();
            return match lhs_l.as_str() {
                "kind" => kind.eq_ignore_ascii_case(rhs_t),
                "tool" => tool.is_some_and(|t| t.eq_ignore_ascii_case(rhs_t)),
                "name" => name.eq_ignore_ascii_case(rhs_t),
                "status" => status.eq_ignore_ascii_case(rhs_t),
                "model" => model.is_some_and(|m| m.eq_ignore_ascii_case(rhs_t)),
                _ => kind.eq_ignore_ascii_case(lhs.trim()) && name.eq_ignore_ascii_case(rhs_t),
            };
        }
        kind.eq_ignore_ascii_case(s)
            || name.eq_ignore_ascii_case(s)
            || status.eq_ignore_ascii_case(s)
            || tool.is_some_and(|t| t.eq_ignore_ascii_case(s))
    }

    /// Match `->` step/tool/kind sequences across local traces (e.g. `"llm -> tool:search -> error"`).
    pub fn match_trajectory(&self, pattern: &str) -> Vec<String> {
        let steps: Vec<&str> = pattern
            .split("->")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if steps.is_empty() {
            return Vec::new();
        }
        let mut matched = Vec::new();
        for trace_id in self.trace_spans.keys() {
            let spans = self.ordered_trace_spans(trace_id);
            let mut step_idx = 0usize;
            for sp in spans {
                if self.span_matches_step(sp, steps[step_idx]) {
                    step_idx += 1;
                    if step_idx == steps.len() {
                        matched.push(trace_id.clone());
                        break;
                    }
                }
            }
        }
        matched.sort();
        matched
    }

    /// Detect on-device infinite agent tool/step loops (direct repeats and period-2/3 cycles).
    pub fn detect_agent_loops(&self, min_repeats: usize) -> Vec<EdgeLoopFinding> {
        let threshold = min_repeats.max(2);
        let mut findings = Vec::new();
        let mut trace_ids: Vec<&String> = self.trace_spans.keys().collect();
        trace_ids.sort();

        for trace_id in trace_ids {
            let spans = self.ordered_trace_spans(trace_id);
            if spans.len() < threshold {
                continue;
            }
            let sigs: Vec<String> = spans
                .iter()
                .map(|s| {
                    if let Some(tid) = s.tool_name_id {
                        format!("tool:{}", self.strings.resolve(tid))
                    } else {
                        format!(
                            "{}:{}",
                            self.strings.resolve(s.kind_id),
                            self.strings.resolve(s.name_id)
                        )
                    }
                })
                .collect();

            let mut i = 0usize;
            while i < sigs.len() {
                // Check period 1, then 2, then 3
                let mut found_here = false;
                for period in 1..=3usize {
                    if i + period * threshold > sigs.len() {
                        continue;
                    }
                    // For period > 1, ensure the cycle itself isn't all identical (handled by period 1)
                    if period > 1 && sigs[i..i + period].iter().all(|x| x == &sigs[i]) {
                        continue;
                    }
                    let mut reps = 1usize;
                    while i + (reps + 1) * period <= sigs.len()
                        && sigs[i + reps * period..i + (reps + 1) * period]
                            == sigs[i..i + period]
                    {
                        reps += 1;
                    }
                    if reps >= threshold {
                        let end = i + reps * period;
                        let step_sig = sigs[i..i + period].join(" -> ");
                        let span_ids = spans[i..end]
                            .iter()
                            .map(|s| s.span_id.clone())
                            .collect();
                        findings.push(EdgeLoopFinding {
                            trace_id: trace_id.clone(),
                            step_signature: step_sig,
                            repeat_count: reps,
                            start_index: i,
                            span_ids,
                        });
                        i = end;
                        found_here = true;
                        break;
                    }
                }
                if !found_here {
                    i += 1;
                }
            }
        }
        findings
    }

    /// Ingest a robotics / IoT sensor telemetry frame into the bounded ring using lossless
    /// temporal float-XOR + zero-run RLE deduplication.
    pub fn ingest_sensor_frame(
        &mut self,
        episode_id: &str,
        timestamp_ms: u64,
        modality: &str,
        values: Vec<f32>,
    ) {
        if self.max_sensor_frames == 0 {
            return;
        }
        let ts = self.current_timestamp_ms(timestamp_ms);
        let ep_id = self.strings.intern(episode_id);
        let mod_id = self.strings.intern(modality);
        let stream_key = (ep_id, mod_id);

        let (mean, min_val, max_val) = if values.is_empty() {
            (0.0, 0.0, 0.0)
        } else {
            let mut sum = 0.0f64;
            let mut mn = f32::INFINITY;
            let mut mx = f32::NEG_INFINITY;
            for &v in &values {
                sum += v as f64;
                if v < mn {
                    mn = v;
                }
                if v > mx {
                    mx = v;
                }
            }
            ((sum / values.len() as f64) as f32, mn, mx)
        };

        if self.max_sensor_frames == 0 {
            return;
        }
        // Evict BEFORE delta-encoding so if the evicted frame was the only frame for `stream_key`,
        // `sensor_last_state` is cleared first and the incoming frame is encoded as a fresh keyframe
        // rather than an orphaned delta.
        while self.sensor_frames.len() >= self.max_sensor_frames {
            self.evict_oldest_sensor_frame();
        }

        let force_keyframe = match self.sensor_last_state.get(&stream_key) {
            Some((_, since_kf)) => *since_kf >= SENSOR_KEYFRAME_INTERVAL,
            None => true,
        };

        let prev = if force_keyframe {
            None
        } else {
            self.sensor_last_state.get(&stream_key).map(|(v, _)| v.as_slice())
        };
        let (is_keyframe, encoded) = encode_sensor_values(&values, prev);
        let logical_len = (values.len() * 4) as u64;
        let stored_len = encoded.len() as u64;

        let since_kf = if is_keyframe {
            0
        } else {
            self.sensor_last_state
                .get(&stream_key)
                .map_or(0, |(_, c)| c + 1)
        };
        let wal_payload = if self.wal_enabled && !self.wal_replaying {
            let mut p = Vec::with_capacity(32 + episode_id.len() + modality.len() + values.len() * 4);
            write_str(&mut p, episode_id);
            varint::encode_u64(ts, &mut p);
            write_str(&mut p, modality);
            write_f32_slice(&mut p, &values);
            Some(p)
        } else {
            None
        };
        self.sensor_last_state
            .insert(stream_key, (values, since_kf));

        self.sensor_logical_bytes += logical_len;
        self.sensor_stored_bytes += stored_len;
        self.sensor_frames.push_back(CompressedSensorFrame {
            episode_id_str: ep_id,
            modality_id: mod_id,
            timestamp_ms: ts,
            dim: (logical_len / 4) as u32,
            is_keyframe,
            encoded,
            mean,
            min_val,
            max_val,
        });
        if let Some(p) = wal_payload {
            let _ = self.append_wal_frame(WAL_OP_INGEST_SENSOR_FRAME, &p);
        }
    }

    fn evict_oldest_sensor_frame(&mut self) {
        let Some(old) = self.sensor_frames.pop_front() else {
            return;
        };
        let key = (old.episode_id_str, old.modality_id);
        let decoded_old = decode_sensor_values(
            old.is_keyframe,
            old.dim as usize,
            &old.encoded,
            self.sensor_oldest_state.get(&key).map(Vec::as_slice),
        )
        .ok();
        self.sensor_logical_bytes = self
            .sensor_logical_bytes
            .saturating_sub((old.dim as u64) * 4);
        self.sensor_stored_bytes = self
            .sensor_stored_bytes
            .saturating_sub(old.encoded.len() as u64);

        if let Some(old_vals) = decoded_old {
            // Promote the next remaining frame in the same stream to a keyframe if it was a delta!
            let mut promoted = false;
            for f in &mut self.sensor_frames {
                if (f.episode_id_str, f.modality_id) == key {
                    if !f.is_keyframe
                        && let Ok(next_vals) = decode_sensor_values(
                            false,
                            f.dim as usize,
                            &f.encoded,
                            Some(&old_vals),
                        )
                    {
                        let old_enc_len = f.encoded.len() as u64;
                        let (_, raw_kf) = encode_sensor_values(&next_vals, None);
                        let new_enc_len = raw_kf.len() as u64;
                        f.is_keyframe = true;
                        f.encoded = raw_kf;
                        self.sensor_stored_bytes = self
                            .sensor_stored_bytes
                            .saturating_sub(old_enc_len)
                            .saturating_add(new_enc_len);
                    }
                    promoted = true;
                    break;
                }
            }
            if promoted {
                self.sensor_oldest_state.remove(&key);
            } else {
                self.sensor_oldest_state.remove(&key);
                self.sensor_last_state.remove(&key);
            }
        }
    }

    /// Reconstruct lossless sensor frames (optionally filtered by `episode_id` and/or `modality`).
    pub fn get_sensor_frames(
        &self,
        episode_id: Option<&str>,
        modality: Option<&str>,
    ) -> Result<Vec<EdgeSensorFrame>> {
        let mut states: HashMap<(u32, u32), Vec<f32>> = HashMap::new();
        let mut out = Vec::new();
        for f in &self.sensor_frames {
            let key = (f.episode_id_str, f.modality_id);
            let vals = decode_sensor_values(
                f.is_keyframe,
                f.dim as usize,
                &f.encoded,
                states.get(&key).map(Vec::as_slice),
            )?;
            states.insert(key, vals.clone());
            let ep = self.strings.resolve(f.episode_id_str);
            let md = self.strings.resolve(f.modality_id);
            if episode_id.is_some_and(|want| want != ep) {
                continue;
            }
            if modality.is_some_and(|want| want != md) {
                continue;
            }
            out.push(EdgeSensorFrame {
                episode_id: ep.to_string(),
                timestamp_ms: f.timestamp_ms,
                modality: md.to_string(),
                values: vals,
            });
        }
        Ok(out)
    }

    // ── 8. Universal Dedup Telemetry & Overall Stats ─────────────────────────────────────────────

    /// Report detailed universal deduplication telemetry across all 6 storage layers.
    pub fn dedup_stats(&self) -> EdgeDedupStats {
        let logical_total = self.chunks.logical_bytes
            + self.strings.logical_bytes
            + self.vector_pool.logical_bytes
            + self.sensor_logical_bytes;
        let stored_total = self.chunks.stored_bytes
            + self.strings.stored_bytes
            + self.vector_pool.stored_bytes
            + self.sensor_stored_bytes;
        let dedup_ratio = if stored_total > 0 {
            logical_total as f64 / stored_total as f64
        } else {
            1.0
        };
        EdgeDedupStats {
            logical_bytes_total: logical_total,
            stored_bytes_total: stored_total,
            dedup_ratio,
            unique_chunks: self.chunks.chunks.len(),
            total_chunk_refs: self.chunks.total_chunk_refs,
            chunk_logical_bytes: self.chunks.logical_bytes,
            chunk_stored_bytes: self.chunks.stored_bytes,
            unique_strings: self.strings.unique_count(),
            total_string_refs: self.strings.total_refs,
            string_logical_bytes: self.strings.logical_bytes,
            string_stored_bytes: self.strings.stored_bytes,
            unique_vectors: self.vector_pool.vectors.len(),
            total_vector_refs: self.vector_pool.total_refs,
            vector_logical_bytes: self.vector_pool.logical_bytes,
            vector_stored_bytes: self.vector_pool.stored_bytes,
            frames_stored: self.frames.len(),
            frame_logical_bytes: self.frame_logical_bytes,
            frame_stored_bytes: self.frame_stored_bytes,
            sensor_frames_stored: self.sensor_frames.len(),
            sensor_logical_bytes: self.sensor_logical_bytes,
            sensor_stored_bytes: self.sensor_stored_bytes,
        }
    }

    /// Return comprehensive engine statistics including KV-cache and universal deduplication metrics.
    pub fn stats(&self) -> EdgeStats {
        EdgeStats {
            spans: self.spans.len(),
            merkle_nodes: self.merkle_nodes.len(),
            blobs: self.chunks.blobs.len(),
            vectors: self.vectors.len(),
            memories: self.memories.len(),
            memory_edges: self.memory_edges.len(),
            frames: self.frames.len(),
            sensor_frames: self.sensor_frames.len(),
            kv_cache: self.kv_cache_stats(),
            dedup: self.dedup_stats(),
        }
    }

    // ── 9. Lightweight Embedded SQL Engine ───────────────────────────────────────────────────────

    /// Execute embedded SQL over virtual tables:
    /// `spans`, `memories`, `vectors`, `sensors`, `kv_cache`, `agent_loops`, `dedup_stats`.
    pub fn query_sql(&self, sql: &str) -> Result<EdgeQueryResult> {
        let parsed = parse_edge_sql(sql)?;
        let rows = self.materialize_table(&parsed.table)?;

        let filtered: Vec<BTreeMap<String, JsonValue>> = rows
            .into_iter()
            .filter(|row| parsed.where_clauses.iter().all(|p| eval_sql_pred(row, p)))
            .collect();

        let has_agg = parsed.select_items.iter().any(|s| s.agg.is_some());
        let (columns, mut out_rows): (Vec<String>, Vec<Vec<JsonValue>>) =
            if !parsed.group_by.is_empty() || has_agg {
                let mut groups: BTreeMap<Vec<String>, Vec<&BTreeMap<String, JsonValue>>> =
                    BTreeMap::new();
                if parsed.group_by.is_empty() {
                    groups.insert(Vec::new(), filtered.iter().collect());
                } else {
                    for row in &filtered {
                        let key: Vec<String> = parsed
                            .group_by
                            .iter()
                            .map(|c| {
                                row.get(c)
                                    .map(JsonValue::to_canonical_string)
                                    .unwrap_or_else(|| "null".to_string())
                            })
                            .collect();
                        groups.entry(key).or_default().push(row);
                    }
                }
                let cols: Vec<String> = parsed
                    .select_items
                    .iter()
                    .map(|item| item.output_name())
                    .collect();
                let mut rows_vec = Vec::with_capacity(groups.len());
                for (_, grp) in groups {
                    let mut vals = Vec::with_capacity(parsed.select_items.len());
                    for item in &parsed.select_items {
                        vals.push(eval_select_agg(&grp, item));
                    }
                    rows_vec.push(vals);
                }
                (cols, rows_vec)
            } else {
                let cols = if parsed.select_star {
                    default_table_columns(&parsed.table)
                } else {
                    parsed
                        .select_items
                        .iter()
                        .map(|item| item.output_name())
                        .collect()
                };
                let mut rows_vec = Vec::with_capacity(filtered.len());
                for row in &filtered {
                    let vals: Vec<JsonValue> = if parsed.select_star {
                        cols.iter()
                            .map(|c| row.get(c).cloned().unwrap_or(JsonValue::Null))
                            .collect()
                    } else {
                        parsed
                            .select_items
                            .iter()
                            .map(|item| row.get(&item.expr).cloned().unwrap_or(JsonValue::Null))
                            .collect()
                    };
                    rows_vec.push(vals);
                }
                (cols, rows_vec)
            };

        if let Some((ref order_col, desc)) = parsed.order_by {
            let order_idx = columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case(order_col));
            if let Some(idx) = order_idx {
                out_rows.sort_by(|a, b| {
                    let ord = cmp_json_values(&a[idx], &b[idx]);
                    if desc { ord.reverse() } else { ord }
                });
            } else if !has_agg && parsed.group_by.is_empty() && !filtered.is_empty() {
                // Sort using filtered rows if ORDER BY column wasn't projected
                let mut paired: Vec<(JsonValue, Vec<JsonValue>)> = filtered
                    .iter()
                    .zip(out_rows)
                    .map(|(r, v)| (r.get(order_col).cloned().unwrap_or(JsonValue::Null), v))
                    .collect();
                paired.sort_by(|a, b| {
                    let ord = cmp_json_values(&a.0, &b.0);
                    if desc { ord.reverse() } else { ord }
                });
                out_rows = paired.into_iter().map(|(_, v)| v).collect();
            }
        }

        if let Some(lim) = parsed.limit {
            out_rows.truncate(lim);
        }

        Ok(EdgeQueryResult {
            columns,
            rows: out_rows,
        })
    }

    fn materialize_table(&self, table: &str) -> Result<Vec<BTreeMap<String, JsonValue>>> {
        match table.to_ascii_lowercase().as_str() {
            "spans" => {
                let mut out = Vec::with_capacity(self.spans.len());
                for s in &self.spans {
                    let mut m = BTreeMap::new();
                    m.insert("span_id".into(), JsonValue::String(s.span_id.clone()));
                    m.insert(
                        "trace_id".into(),
                        JsonValue::String(self.strings.resolve(s.trace_id_str).to_string()),
                    );
                    m.insert(
                        "parent_span_id".into(),
                        s.parent_span_id
                            .clone()
                            .map_or(JsonValue::Null, JsonValue::String),
                    );
                    m.insert(
                        "name".into(),
                        JsonValue::String(self.strings.resolve(s.name_id).to_string()),
                    );
                    m.insert(
                        "kind".into(),
                        JsonValue::String(self.strings.resolve(s.kind_id).to_string()),
                    );
                    m.insert(
                        "model".into(),
                        s.model_id
                            .map(|id| JsonValue::String(self.strings.resolve(id).to_string()))
                            .unwrap_or(JsonValue::Null),
                    );
                    m.insert(
                        "tool_name".into(),
                        s.tool_name_id
                            .map(|id| JsonValue::String(self.strings.resolve(id).to_string()))
                            .unwrap_or(JsonValue::Null),
                    );
                    m.insert(
                        "status".into(),
                        JsonValue::String(self.strings.resolve(s.status_id).to_string()),
                    );
                    m.insert(
                        "error_message".into(),
                        s.error_blob
                            .and_then(|h| self.chunks.get_string(&h).ok())
                            .map_or(JsonValue::Null, JsonValue::String),
                    );
                    m.insert("timestamp_ms".into(), JsonValue::Int(s.timestamp_ms as i64));
                    m.insert("latency_ms".into(), JsonValue::Float(s.latency_ms));
                    m.insert("input_tokens".into(), JsonValue::Int(s.input_tokens as i64));
                    m.insert(
                        "output_tokens".into(),
                        JsonValue::Int(s.output_tokens as i64),
                    );
                    m.insert("cost_usd".into(), JsonValue::Float(s.cost_usd));
                    m.insert(
                        "prompt_head_hash".into(),
                        s.prompt_head_hash
                            .map(|h| JsonValue::String(hex_encode(&h)))
                            .unwrap_or(JsonValue::Null),
                    );
                    m.insert(
                        "output_text".into(),
                        s.output_blob
                            .and_then(|h| self.chunks.get_string(&h).ok())
                            .map_or(JsonValue::Null, JsonValue::String),
                    );
                    for (ak, av) in self.resolve_attrs(s.attrs_blob) {
                        m.insert(format!("attrs.{ak}"), av);
                    }
                    out.push(m);
                }
                Ok(out)
            }
            "memories" => {
                let mut out = Vec::with_capacity(self.memories.len());
                for mem in self.memories.values() {
                    let mut m = BTreeMap::new();
                    m.insert("id".into(), JsonValue::String(mem.id.clone()));
                    m.insert(
                        "user_id".into(),
                        JsonValue::String(self.strings.resolve(mem.user_id_str).to_string()),
                    );
                    m.insert(
                        "content".into(),
                        JsonValue::String(
                            self.chunks.get_string(&mem.content_blob).unwrap_or_default(),
                        ),
                    );
                    m.insert(
                        "valid_from_ms".into(),
                        JsonValue::Int(mem.valid_from_ms as i64),
                    );
                    m.insert(
                        "valid_until_ms".into(),
                        mem.valid_until_ms
                            .map(|v| JsonValue::Int(v as i64))
                            .unwrap_or(JsonValue::Null),
                    );
                    m.insert(
                        "ingested_at_ms".into(),
                        JsonValue::Int(mem.ingested_at_ms as i64),
                    );
                    m.insert("importance".into(), JsonValue::Float(mem.importance as f64));
                    m.insert("active".into(), JsonValue::Bool(mem.valid_until_ms.is_none()));
                    out.push(m);
                }
                Ok(out)
            }
            "vectors" => {
                let mut out = Vec::with_capacity(self.vectors.len());
                for vdoc in self.vectors.values() {
                    let mut m = BTreeMap::new();
                    m.insert("id".into(), JsonValue::String(vdoc.id.clone()));
                    m.insert(
                        "namespace".into(),
                        JsonValue::String(self.strings.resolve(vdoc.namespace_id).to_string()),
                    );
                    let (dim, norm) = self
                        .vector_pool
                        .get(&vdoc.vec_hash)
                        .map_or((0, 0.0), |sv| (sv.dim, sv.norm as f64));
                    m.insert("dim".into(), JsonValue::Int(dim as i64));
                    m.insert("norm".into(), JsonValue::Float(norm));
                    m.insert(
                        "text".into(),
                        vdoc.text_blob
                            .and_then(|h| self.chunks.get_string(&h).ok())
                            .map_or(JsonValue::Null, JsonValue::String),
                    );
                    for (mk, mv) in self.resolve_attrs(vdoc.metadata_blob) {
                        m.entry(mk).or_insert(mv);
                    }
                    out.push(m);
                }
                Ok(out)
            }
            "sensors" => {
                let mut out = Vec::with_capacity(self.sensor_frames.len());
                for sf in &self.sensor_frames {
                    let mut m = BTreeMap::new();
                    m.insert(
                        "episode_id".into(),
                        JsonValue::String(self.strings.resolve(sf.episode_id_str).to_string()),
                    );
                    m.insert("timestamp_ms".into(), JsonValue::Int(sf.timestamp_ms as i64));
                    m.insert(
                        "modality".into(),
                        JsonValue::String(self.strings.resolve(sf.modality_id).to_string()),
                    );
                    m.insert("dim".into(), JsonValue::Int(sf.dim as i64));
                    m.insert("mean".into(), JsonValue::Float(sf.mean as f64));
                    m.insert("min_val".into(), JsonValue::Float(sf.min_val as f64));
                    m.insert("max_val".into(), JsonValue::Float(sf.max_val as f64));
                    out.push(m);
                }
                Ok(out)
            }
            "kv_cache" => {
                let kv = self.kv_cache_stats();
                let mut m = BTreeMap::new();
                m.insert(
                    "total_conversations".into(),
                    JsonValue::Int(kv.total_conversations as i64),
                );
                m.insert(
                    "total_merkle_nodes".into(),
                    JsonValue::Int(kv.total_merkle_nodes as i64),
                );
                m.insert(
                    "total_logical_bytes".into(),
                    JsonValue::Int(kv.total_logical_bytes as i64),
                );
                m.insert(
                    "total_physical_bytes".into(),
                    JsonValue::Int(kv.total_physical_bytes as i64),
                );
                m.insert(
                    "compression_dedup_ratio".into(),
                    JsonValue::Float(kv.compression_dedup_ratio),
                );
                m.insert(
                    "total_turns_ingested".into(),
                    JsonValue::Int(kv.total_turns_ingested as i64),
                );
                m.insert(
                    "reused_prefix_turns".into(),
                    JsonValue::Int(kv.reused_prefix_turns as i64),
                );
                m.insert(
                    "kv_cache_reuse_ratio".into(),
                    JsonValue::Float(kv.kv_cache_reuse_ratio),
                );
                m.insert(
                    "cache_bust_cliffs".into(),
                    JsonValue::Int(kv.cache_bust_cliffs.len() as i64),
                );
                Ok(vec![m])
            }
            "agent_loops" => {
                let loops = self.detect_agent_loops(3);
                let mut out = Vec::with_capacity(loops.len());
                for lp in loops {
                    let mut m = BTreeMap::new();
                    m.insert("trace_id".into(), JsonValue::String(lp.trace_id));
                    m.insert("step_signature".into(), JsonValue::String(lp.step_signature));
                    m.insert("repeat_count".into(), JsonValue::Int(lp.repeat_count as i64));
                    m.insert("start_index".into(), JsonValue::Int(lp.start_index as i64));
                    out.push(m);
                }
                Ok(out)
            }
            "dedup_stats" => {
                let d = self.dedup_stats();
                let mut m = BTreeMap::new();
                m.insert(
                    "logical_bytes_total".into(),
                    JsonValue::Int(d.logical_bytes_total as i64),
                );
                m.insert(
                    "stored_bytes_total".into(),
                    JsonValue::Int(d.stored_bytes_total as i64),
                );
                m.insert("dedup_ratio".into(), JsonValue::Float(d.dedup_ratio));
                m.insert("unique_chunks".into(), JsonValue::Int(d.unique_chunks as i64));
                m.insert(
                    "total_chunk_refs".into(),
                    JsonValue::Int(d.total_chunk_refs as i64),
                );
                m.insert(
                    "unique_strings".into(),
                    JsonValue::Int(d.unique_strings as i64),
                );
                m.insert(
                    "total_string_refs".into(),
                    JsonValue::Int(d.total_string_refs as i64),
                );
                m.insert(
                    "unique_vectors".into(),
                    JsonValue::Int(d.unique_vectors as i64),
                );
                m.insert(
                    "total_vector_refs".into(),
                    JsonValue::Int(d.total_vector_refs as i64),
                );
                m.insert("frames_stored".into(), JsonValue::Int(d.frames_stored as i64));
                m.insert(
                    "sensor_frames_stored".into(),
                    JsonValue::Int(d.sensor_frames_stored as i64),
                );
                Ok(vec![m])
            }
            other => Err(DbError::QueryExec(format!(
                "unknown edge table '{other}' (expected spans, memories, vectors, sensors, kv_cache, agent_loops, or dedup_stats)"
            ))),
        }
    }

    // ── 10. Single-Buffer / Single-File `.tedge` Binary Snapshot + Cloud NDJSON Sync ─────────────

    /// Serialize the entire database into a self-verifying `.tedge` binary buffer
    /// (`TEDG\x01`, raw length, CRC32C checksum, LZ4-compressed canonical payload).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut raw = Vec::with_capacity(4096);

        // Header counters
        varint::encode_u64(self.next_seq, &mut raw);
        raw.push(u8::from(self.store_exact_f32));
        varint::encode_u64(self.max_sensor_frames as u64, &mut raw);
        varint::encode_u64(self.total_conversations, &mut raw);
        varint::encode_u64(self.total_turns_ingested, &mut raw);
        varint::encode_u64(self.reused_prefix_turns, &mut raw);
        varint::encode_u64(self.merkle_logical_bytes, &mut raw);
        varint::encode_u64(self.merkle_physical_bytes, &mut raw);
        varint::encode_u64(self.frame_logical_bytes, &mut raw);
        varint::encode_u64(self.frame_stored_bytes, &mut raw);

        // 1. StringPool (skip index 0 empty string)
        varint::encode_u64(self.strings.strings.len() as u64, &mut raw);
        varint::encode_u64(self.strings.total_refs, &mut raw);
        varint::encode_u64(self.strings.logical_bytes, &mut raw);
        for s in &self.strings.strings {
            write_str(&mut raw, s);
        }

        // 2. ChunkPool: chunks + blobs (deterministic sorted order)
        varint::encode_u64(self.chunks.total_chunk_refs, &mut raw);
        varint::encode_u64(self.chunks.logical_bytes, &mut raw);
        let mut chunk_keys: Vec<&[u8; 32]> = self.chunks.chunks.keys().collect();
        chunk_keys.sort();
        varint::encode_u64(chunk_keys.len() as u64, &mut raw);
        for k in chunk_keys {
            let c = &self.chunks.chunks[k];
            raw.extend_from_slice(k);
            varint::encode_u64(c.raw_len as u64, &mut raw);
            varint::encode_u64(c.ref_count, &mut raw);
            write_bytes(&mut raw, &c.compressed);
        }

        let mut blob_keys: Vec<&[u8; 32]> = self.chunks.blobs.keys().collect();
        blob_keys.sort();
        varint::encode_u64(blob_keys.len() as u64, &mut raw);
        for k in blob_keys {
            let b = &self.chunks.blobs[k];
            raw.extend_from_slice(k);
            varint::encode_u64(b.raw_len, &mut raw);
            varint::encode_u64(b.ref_count, &mut raw);
            varint::encode_u64(b.chunk_hashes.len() as u64, &mut raw);
            for ch in &b.chunk_hashes {
                raw.extend_from_slice(ch);
            }
        }

        // 3. VectorPool (sorted by hash)
        varint::encode_u64(self.vector_pool.total_refs, &mut raw);
        varint::encode_u64(self.vector_pool.logical_bytes, &mut raw);
        let mut vec_keys: Vec<&[u8; 32]> = self.vector_pool.vectors.keys().collect();
        vec_keys.sort();
        varint::encode_u64(vec_keys.len() as u64, &mut raw);
        for k in vec_keys {
            let sv = &self.vector_pool.vectors[k];
            raw.extend_from_slice(k);
            varint::encode_u64(sv.dim as u64, &mut raw);
            raw.extend_from_slice(&sv.norm.to_le_bytes());
            raw.extend_from_slice(&sv.min_val.to_le_bytes());
            raw.extend_from_slice(&sv.scale.to_le_bytes());
            varint::encode_u64(sv.ref_count, &mut raw);
            write_bytes(&mut raw, &sv.sq8);
            varint::encode_u64(sv.sign_bits.len() as u64, &mut raw);
            for &w in &sv.sign_bits {
                raw.extend_from_slice(&w.to_le_bytes());
            }
            if let Some(ref exact) = sv.exact_f32 {
                raw.push(1u8);
                for &f in exact {
                    raw.extend_from_slice(&f.to_le_bytes());
                }
            } else {
                raw.push(0u8);
            }
        }

        // 4. Merkle nodes (sorted by hash)
        let mut mn_keys: Vec<&[u8; 32]> = self.merkle_nodes.keys().collect();
        mn_keys.sort();
        varint::encode_u64(mn_keys.len() as u64, &mut raw);
        for k in mn_keys {
            let n = &self.merkle_nodes[k];
            raw.extend_from_slice(k);
            write_opt_hash(&mut raw, n.parent);
            varint::encode_u64(n.depth as u64, &mut raw);
            varint::encode_u64(n.role_id as u64, &mut raw);
            raw.extend_from_slice(&n.content_blob);
            varint::encode_u64(n.raw_len as u64, &mut raw);
            varint::encode_u64(n.token_est as u64, &mut raw);
            varint::encode_u64(n.ref_count, &mut raw);
        }

        // 5. Cache-bust cliffs & trace_last_kv
        varint::encode_u64(self.cache_bust_cliffs.len() as u64, &mut raw);
        for c in &self.cache_bust_cliffs {
            write_str(&mut raw, &c.trace_id);
            write_str(&mut raw, &c.span_id);
            varint::encode_u64(c.turn_index as u64, &mut raw);
            varint::encode_u64(c.total_turns as u64, &mut raw);
            raw.extend_from_slice(&c.previous_reuse_ratio.to_le_bytes());
            raw.extend_from_slice(&c.current_reuse_ratio.to_le_bytes());
            varint::encode_u64(c.busted_tokens_est, &mut raw);
        }
        let mut kv_keys: Vec<&String> = self.trace_last_kv.keys().collect();
        kv_keys.sort();
        varint::encode_u64(kv_keys.len() as u64, &mut raw);
        for k in kv_keys {
            let (turns, ratio) = self.trace_last_kv[k];
            write_str(&mut raw, k);
            varint::encode_u64(turns as u64, &mut raw);
            raw.extend_from_slice(&ratio.to_le_bytes());
        }

        // 6. Spans
        varint::encode_u64(self.spans.len() as u64, &mut raw);
        for s in &self.spans {
            write_str(&mut raw, &s.span_id);
            varint::encode_u64(s.trace_id_str as u64, &mut raw);
            write_opt_str(&mut raw, s.parent_span_id.as_deref());
            varint::encode_u64(s.name_id as u64, &mut raw);
            varint::encode_u64(s.kind_id as u64, &mut raw);
            write_opt_u32(&mut raw, s.model_id);
            write_opt_u32(&mut raw, s.tool_name_id);
            write_opt_hash(&mut raw, s.tool_args_blob);
            write_opt_hash(&mut raw, s.tool_result_blob);
            varint::encode_u64(s.status_id as u64, &mut raw);
            write_opt_hash(&mut raw, s.error_blob);
            varint::encode_u64(s.timestamp_ms, &mut raw);
            raw.extend_from_slice(&s.latency_ms.to_le_bytes());
            varint::encode_u64(s.input_tokens, &mut raw);
            varint::encode_u64(s.output_tokens, &mut raw);
            raw.extend_from_slice(&s.cost_usd.to_le_bytes());
            write_opt_hash(&mut raw, s.prompt_head_hash);
            write_opt_hash(&mut raw, s.output_blob);
            write_opt_hash(&mut raw, s.attrs_blob);
        }

        // 7. Vectors
        varint::encode_u64(self.vectors.len() as u64, &mut raw);
        for v in self.vectors.values() {
            write_str(&mut raw, &v.id);
            varint::encode_u64(v.namespace_id as u64, &mut raw);
            raw.extend_from_slice(&v.vec_hash);
            write_opt_hash(&mut raw, v.text_blob);
            write_opt_hash(&mut raw, v.metadata_blob);
        }

        // 8. Memories & edges
        varint::encode_u64(self.memories.len() as u64, &mut raw);
        for m in self.memories.values() {
            write_str(&mut raw, &m.id);
            varint::encode_u64(m.user_id_str as u64, &mut raw);
            raw.extend_from_slice(&m.content_blob);
            write_opt_hash(&mut raw, m.vec_hash);
            varint::encode_u64(m.valid_from_ms, &mut raw);
            if let Some(vu) = m.valid_until_ms {
                raw.push(1u8);
                varint::encode_u64(vu, &mut raw);
            } else {
                raw.push(0u8);
            }
            varint::encode_u64(m.ingested_at_ms, &mut raw);
            raw.extend_from_slice(&m.importance.to_le_bytes());
        }
        varint::encode_u64(self.memory_edges.len() as u64, &mut raw);
        for e in &self.memory_edges {
            write_str(&mut raw, &e.from_id);
            varint::encode_u64(e.relation_id as u64, &mut raw);
            write_str(&mut raw, &e.to_id);
        }

        // 9. Frames (sorted by hash)
        let mut f_keys: Vec<&[u8; 32]> = self.frames.keys().collect();
        f_keys.sort();
        varint::encode_u64(f_keys.len() as u64, &mut raw);
        for k in f_keys {
            let f = &self.frames[k];
            raw.extend_from_slice(k);
            varint::encode_u64(f.raw_len as u64, &mut raw);
            varint::encode_u64(f.width as u64, &mut raw);
            varint::encode_u64(f.height as u64, &mut raw);
            varint::encode_u64(f.format_id as u64, &mut raw);
            varint::encode_u64(f.ref_count, &mut raw);
            match f.encoding {
                FrameEncoding::Full { blob_hash } => {
                    raw.push(0u8);
                    raw.extend_from_slice(&blob_hash);
                }
                FrameEncoding::XorDelta {
                    base_hash,
                    delta_blob,
                    chain_depth,
                } => {
                    raw.push(1u8);
                    raw.extend_from_slice(&base_hash);
                    raw.extend_from_slice(&delta_blob);
                    varint::encode_u64(chain_depth as u64, &mut raw);
                }
            }
        }

        // 10. Sensor frames
        varint::encode_u64(self.sensor_frames.len() as u64, &mut raw);
        for sf in &self.sensor_frames {
            varint::encode_u64(sf.episode_id_str as u64, &mut raw);
            varint::encode_u64(sf.modality_id as u64, &mut raw);
            varint::encode_u64(sf.timestamp_ms, &mut raw);
            varint::encode_u64(sf.dim as u64, &mut raw);
            raw.push(u8::from(sf.is_keyframe));
            raw.extend_from_slice(&sf.mean.to_le_bytes());
            raw.extend_from_slice(&sf.min_val.to_le_bytes());
            raw.extend_from_slice(&sf.max_val.to_le_bytes());
            write_bytes(&mut raw, &sf.encoded);
        }

        // 11. Checkpoint WAL watermark (v2)
        varint::encode_u64(self.checkpoint_wal_seq.max(self.wal_seq), &mut raw);

        if raw.len() > MAX_EDGE_SNAPSHOT_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "edge snapshot raw size {} exceeds {} byte limit",
                raw.len(),
                MAX_EDGE_SNAPSHOT_BYTES
            )));
        }

        let compressed = lz4::compress(&raw);
        let crc = crc32c(&compressed);

        let mut out = Vec::with_capacity(14 + compressed.len());
        out.extend_from_slice(&EDGE_MAGIC);
        out.push(EDGE_VERSION);
        out.push(EDGE_FLAG_LZ4);
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&compressed);
        Ok(out)
    }

    /// Deserialize a `.tedge` binary buffer, verifying magic, version, zip-bomb cap, and CRC32C
    /// BEFORE decompressing, and automatically rebuilding derived in-memory indexes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 14 {
            return Err(DbError::Corruption("truncated .tedge snapshot header".into()));
        }
        if bytes[0..4] != EDGE_MAGIC {
            return Err(DbError::Corruption("invalid .tedge magic bytes".into()));
        }
        let version = bytes[4];
        if version != 1 && version != EDGE_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported .tedge version {version}"
            )));
        }
        let flags = bytes[5];
        let raw_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        if raw_len > MAX_EDGE_SNAPSHOT_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                ".tedge declared raw length {raw_len} exceeds safety limit {MAX_EDGE_SNAPSHOT_BYTES}"
            )));
        }
        let expected_crc = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
        let body = &bytes[14..];
        let actual_crc = crc32c(body);
        if actual_crc != expected_crc {
            return Err(DbError::Corruption(format!(
                ".tedge CRC32C mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            )));
        }

        let raw_cow: Cow<'_, [u8]> = if (flags & EDGE_FLAG_LZ4) != 0 {
            Cow::Owned(lz4::decompress_bounded(body, raw_len)?)
        } else {
            if body.len() != raw_len {
                return Err(DbError::Corruption(format!(
                    ".tedge uncompressed length {} != declared {}",
                    body.len(),
                    raw_len
                )));
            }
            Cow::Borrowed(body)
        };
        let raw: &[u8] = &raw_cow;
        if raw.len() != raw_len {
            return Err(DbError::Corruption(format!(
                ".tedge decompressed length {} != declared {}",
                raw.len(),
                raw_len
            )));
        }

        let mut pos = 0usize;
        let mut db = Self::new();

        db.next_seq = varint::decode_u64(raw, &mut pos)?;
        db.store_exact_f32 = read_u8(raw, &mut pos)? != 0;
        db.max_sensor_frames = usize::try_from(varint::decode_u64(raw, &mut pos)?)
            .unwrap_or(DEFAULT_MAX_SENSOR_FRAMES);
        db.total_conversations = varint::decode_u64(raw, &mut pos)?;
        db.total_turns_ingested = varint::decode_u64(raw, &mut pos)?;
        db.reused_prefix_turns = varint::decode_u64(raw, &mut pos)?;
        db.merkle_logical_bytes = varint::decode_u64(raw, &mut pos)?;
        db.merkle_physical_bytes = varint::decode_u64(raw, &mut pos)?;
        db.frame_logical_bytes = varint::decode_u64(raw, &mut pos)?;
        db.frame_stored_bytes = varint::decode_u64(raw, &mut pos)?;

        // 1. StringPool
        let str_count = read_count(raw, &mut pos)?;
        let str_total_refs = varint::decode_u64(raw, &mut pos)?;
        let str_logical = varint::decode_u64(raw, &mut pos)?;
        let str_cap = str_count
            .min(raw.len().saturating_sub(pos))
            .min(MAX_INITIAL_CAPACITY);
        let mut strings = Vec::with_capacity(str_cap);
        let mut lookup = HashMap::with_capacity(str_cap);
        let mut str_stored = 0u64;
        for i in 0..str_count {
            let s = read_str(raw, &mut pos)?;
            if i > 0 {
                str_stored += s.len() as u64;
            }
            lookup.insert(s.clone(), i as u32);
            strings.push(s);
        }
        if strings.is_empty() {
            strings.push(String::new());
            lookup.insert(String::new(), 0);
        }
        db.strings = StringPool {
            strings,
            lookup,
            total_refs: str_total_refs,
            logical_bytes: str_logical,
            stored_bytes: str_stored,
        };

        // 2. ChunkPool
        db.chunks.total_chunk_refs = varint::decode_u64(raw, &mut pos)?;
        db.chunks.logical_bytes = varint::decode_u64(raw, &mut pos)?;
        let chunk_count = read_count(raw, &mut pos)?;
        for _ in 0..chunk_count {
            let h = read_hash(raw, &mut pos)?;
            let c_raw_len_u64 = varint::decode_u64(raw, &mut pos)?;
            if c_raw_len_u64 > MAX_STORED_CHUNK_RAW_BYTES as u64 {
                return Err(DbError::Corruption(format!(
                    "chunk raw_len {c_raw_len_u64} exceeds safety cap {MAX_STORED_CHUNK_RAW_BYTES}"
                )));
            }
            let c_raw_len = c_raw_len_u64 as u32;
            let ref_count = varint::decode_u64(raw, &mut pos)?;
            let compressed = read_bytes(raw, &mut pos)?;
            db.chunks.stored_bytes += compressed.len() as u64;
            db.chunks.chunks.insert(
                h,
                StoredChunk {
                    raw_len: c_raw_len,
                    compressed,
                    ref_count,
                },
            );
        }
        let blob_count = read_count(raw, &mut pos)?;
        for _ in 0..blob_count {
            let h = read_hash(raw, &mut pos)?;
            let b_raw_len = varint::decode_u64(raw, &mut pos)?;
            if b_raw_len > MAX_EDGE_SNAPSHOT_BYTES as u64 {
                return Err(DbError::PayloadTooLarge(format!(
                    "blob declared raw_len {b_raw_len} exceeds safety limit {MAX_EDGE_SNAPSHOT_BYTES}"
                )));
            }
            let ref_count = varint::decode_u64(raw, &mut pos)?;
            let ch_cnt = read_count(raw, &mut pos)?;
            let mut chunk_hashes = Vec::with_capacity(
                ch_cnt
                    .min(raw.len().saturating_sub(pos) / 32)
                    .min(MAX_INITIAL_CAPACITY),
            );
            let mut sum_raw_len: u64 = 0;
            for _ in 0..ch_cnt {
                let ch = read_hash(raw, &mut pos)?;
                let chunk = db.chunks.chunks.get(&ch).ok_or_else(|| {
                    DbError::Corruption(format!("blob references missing chunk {}", hex_encode(&ch)))
                })?;
                sum_raw_len = sum_raw_len.checked_add(chunk.raw_len as u64).ok_or_else(|| {
                    DbError::PayloadTooLarge("blob chunk sum overflowed u64".into())
                })?;
                if sum_raw_len > MAX_EDGE_SNAPSHOT_BYTES as u64 {
                    return Err(DbError::PayloadTooLarge(format!(
                        "blob expanded size {sum_raw_len} exceeds safety limit {MAX_EDGE_SNAPSHOT_BYTES}"
                    )));
                }
                chunk_hashes.push(ch);
            }
            if sum_raw_len != b_raw_len {
                return Err(DbError::Corruption(format!(
                    "blob declared raw_len {b_raw_len} != sum of chunk lengths {sum_raw_len}"
                )));
            }
            db.chunks.blobs.insert(
                h,
                BlobRecipe {
                    raw_len: b_raw_len,
                    chunk_hashes,
                    ref_count,
                },
            );
        }

        // 3. VectorPool
        db.vector_pool.total_refs = varint::decode_u64(raw, &mut pos)?;
        db.vector_pool.logical_bytes = varint::decode_u64(raw, &mut pos)?;
        let vp_count = read_count(raw, &mut pos)?;
        for _ in 0..vp_count {
            let h = read_hash(raw, &mut pos)?;
            let dim = varint::decode_u64(raw, &mut pos)? as u32;
            let norm = read_f32(raw, &mut pos)?;
            let min_val = read_f32(raw, &mut pos)?;
            let scale = read_f32(raw, &mut pos)?;
            let ref_count = varint::decode_u64(raw, &mut pos)?;
            let sq8 = read_bytes(raw, &mut pos)?;
            let sb_len = read_count(raw, &mut pos)?;
            let mut sign_bits = Vec::with_capacity(
                sb_len
                    .min(raw.len().saturating_sub(pos) / 8)
                    .min(MAX_INITIAL_CAPACITY),
            );
            for _ in 0..sb_len {
                sign_bits.push(read_u64_le(raw, &mut pos)?);
            }
            let has_exact = read_u8(raw, &mut pos)? != 0;
            let exact_f32 = if has_exact {
                let mut ex = Vec::with_capacity(
                    (dim as usize)
                        .min(raw.len().saturating_sub(pos) / 4)
                        .min(MAX_INITIAL_CAPACITY),
                );
                for _ in 0..dim {
                    ex.push(read_f32(raw, &mut pos)?);
                }
                Some(ex)
            } else {
                None
            };
            let sv = StoredVector {
                dim,
                norm,
                min_val,
                scale,
                sq8,
                sign_bits,
                exact_f32,
                ref_count,
            };
            db.vector_pool.stored_bytes += sv.stored_bytes() as u64;
            db.vector_pool.vectors.insert(h, sv);
        }

        // 4. Merkle nodes
        let mn_count = read_count(raw, &mut pos)?;
        for _ in 0..mn_count {
            let h = read_hash(raw, &mut pos)?;
            let parent = read_opt_hash(raw, &mut pos)?;
            let depth = varint::decode_u64(raw, &mut pos)? as u32;
            let role_id = varint::decode_u64(raw, &mut pos)? as u32;
            let content_blob = read_hash(raw, &mut pos)?;
            let n_raw_len = varint::decode_u64(raw, &mut pos)? as u32;
            let token_est = varint::decode_u64(raw, &mut pos)? as u32;
            let ref_count = varint::decode_u64(raw, &mut pos)?;
            db.merkle_nodes.insert(
                h,
                MerkleNode {
                    parent,
                    depth,
                    role_id,
                    content_blob,
                    raw_len: n_raw_len,
                    token_est,
                    ref_count,
                },
            );
        }

        // 5. Cache-bust cliffs & trace_last_kv
        let cliff_count = read_count(raw, &mut pos)?;
        for _ in 0..cliff_count {
            db.cache_bust_cliffs.push(EdgeCacheBustCliff {
                trace_id: read_str(raw, &mut pos)?,
                span_id: read_str(raw, &mut pos)?,
                turn_index: varint::decode_u64(raw, &mut pos)? as usize,
                total_turns: varint::decode_u64(raw, &mut pos)? as usize,
                previous_reuse_ratio: read_f64(raw, &mut pos)?,
                current_reuse_ratio: read_f64(raw, &mut pos)?,
                busted_tokens_est: varint::decode_u64(raw, &mut pos)?,
            });
        }
        let kv_count = read_count(raw, &mut pos)?;
        for _ in 0..kv_count {
            let tid = read_str(raw, &mut pos)?;
            let turns = varint::decode_u64(raw, &mut pos)? as usize;
            let ratio = read_f64(raw, &mut pos)?;
            db.trace_last_kv.insert(tid, (turns, ratio));
        }

        // Cumulative BM25 rebuild byte budget so adversarial snapshots with many records referencing
        // one shared large blob cannot cause OOM/CPU amplification on load.
        let mut bm25_budget_remaining = MAX_SNAPSHOT_BM25_BYTES;
        let append_blob_bounded = |chunks: &ChunkPool,
                                   hash: &[u8; 32],
                                   dst: &mut String,
                                   doc_cap: usize| {
            if dst.len() >= doc_cap {
                return;
            }
            if let Some(recipe) = chunks.blobs.get(hash)
                && recipe.raw_len as usize <= MAX_SNAPSHOT_BM25_DOC_BYTES * 4
                && let Ok(s) = chunks.get_string(hash)
            {
                dst.push(' ');
                let take = doc_cap.saturating_sub(dst.len());
                if s.len() <= take {
                    dst.push_str(&s);
                } else {
                    let mut cut = take;
                    while cut > 0 && !s.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    dst.push_str(&s[..cut]);
                }
            }
        };

        // 6. Spans
        let span_count = read_count(raw, &mut pos)?;
        for idx in 0..span_count {
            let span_id = read_str(raw, &mut pos)?;
            let trace_id_str = varint::decode_u64(raw, &mut pos)? as u32;
            let parent_span_id = read_opt_str(raw, &mut pos)?;
            let name_id = varint::decode_u64(raw, &mut pos)? as u32;
            let kind_id = varint::decode_u64(raw, &mut pos)? as u32;
            let model_id = read_opt_u32(raw, &mut pos)?;
            let tool_name_id = read_opt_u32(raw, &mut pos)?;
            let tool_args_blob = read_opt_hash(raw, &mut pos)?;
            let tool_result_blob = read_opt_hash(raw, &mut pos)?;
            let status_id = varint::decode_u64(raw, &mut pos)? as u32;
            let error_blob = read_opt_hash(raw, &mut pos)?;
            let timestamp_ms = varint::decode_u64(raw, &mut pos)?;
            let latency_ms = read_f64(raw, &mut pos)?;
            let input_tokens = varint::decode_u64(raw, &mut pos)?;
            let output_tokens = varint::decode_u64(raw, &mut pos)?;
            let cost_usd = read_f64(raw, &mut pos)?;
            let prompt_head_hash = read_opt_hash(raw, &mut pos)?;
            let output_blob = read_opt_hash(raw, &mut pos)?;
            let attrs_blob = read_opt_hash(raw, &mut pos)?;

            let trace_str = db.strings.resolve(trace_id_str).to_string();
            db.trace_spans.entry(trace_str).or_default().push(idx);

            // Rebuild BM25 entry for span (strictly bounded by cumulative snapshot budget)
            if bm25_budget_remaining > 0 {
                let doc_cap = MAX_SNAPSHOT_BM25_DOC_BYTES.min(bm25_budget_remaining);
                let mut search_buf = db.strings.resolve(name_id).to_string();
                if let Some(tid) = tool_name_id {
                    search_buf.push(' ');
                    search_buf.push_str(db.strings.resolve(tid));
                }
                if let Some(eb) = error_blob {
                    append_blob_bounded(&db.chunks, &eb, &mut search_buf, doc_cap);
                }
                if let Some(ob) = output_blob {
                    append_blob_bounded(&db.chunks, &ob, &mut search_buf, doc_cap);
                }
                if let Some(trb) = tool_result_blob {
                    append_blob_bounded(&db.chunks, &trb, &mut search_buf, doc_cap);
                }
                if let Some(hh) = prompt_head_hash
                    && let Some(node) = db.merkle_nodes.get(&hh)
                {
                    append_blob_bounded(&db.chunks, &node.content_blob, &mut search_buf, doc_cap);
                }
                bm25_budget_remaining = bm25_budget_remaining.saturating_sub(search_buf.len());
                db.bm25.index_doc(
                    format!("span:{span_id}"),
                    span_id.clone(),
                    "span",
                    "spans".to_string(),
                    &search_buf,
                );
            }

            db.spans.push(InternalSpan {
                span_id,
                trace_id_str,
                parent_span_id,
                name_id,
                kind_id,
                model_id,
                tool_name_id,
                tool_args_blob,
                tool_result_blob,
                status_id,
                error_blob,
                timestamp_ms,
                latency_ms,
                input_tokens,
                output_tokens,
                cost_usd,
                prompt_head_hash,
                output_blob,
                attrs_blob,
            });
        }

        // 7. Vectors
        let vec_count = read_count(raw, &mut pos)?;
        for _ in 0..vec_count {
            let id = read_str(raw, &mut pos)?;
            let namespace_id = varint::decode_u64(raw, &mut pos)? as u32;
            let vec_hash = read_hash(raw, &mut pos)?;
            let text_blob = read_opt_hash(raw, &mut pos)?;
            let metadata_blob = read_opt_hash(raw, &mut pos)?;
            if bm25_budget_remaining > 0
                && let Some(tb) = text_blob
            {
                let doc_cap = MAX_SNAPSHOT_BM25_DOC_BYTES.min(bm25_budget_remaining);
                let mut txt = String::new();
                append_blob_bounded(&db.chunks, &tb, &mut txt, doc_cap);
                if !txt.is_empty() {
                    bm25_budget_remaining = bm25_budget_remaining.saturating_sub(txt.len());
                    let ns = db.strings.resolve(namespace_id).to_string();
                    db.bm25
                        .index_doc(format!("vec:{id}"), id.clone(), "vector", ns, txt.trim_start());
                }
            }
            db.vectors.insert(
                id.clone(),
                InternalVectorDoc {
                    id,
                    namespace_id,
                    vec_hash,
                    text_blob,
                    metadata_blob,
                },
            );
        }

        // 8. Memories & edges
        let mem_count = read_count(raw, &mut pos)?;
        for _ in 0..mem_count {
            let id = read_str(raw, &mut pos)?;
            let user_id_str = varint::decode_u64(raw, &mut pos)? as u32;
            let content_blob = read_hash(raw, &mut pos)?;
            let vec_hash = read_opt_hash(raw, &mut pos)?;
            let valid_from_ms = varint::decode_u64(raw, &mut pos)?;
            let valid_until_ms = if read_u8(raw, &mut pos)? != 0 {
                Some(varint::decode_u64(raw, &mut pos)?)
            } else {
                None
            };
            let ingested_at_ms = varint::decode_u64(raw, &mut pos)?;
            let importance = read_f32(raw, &mut pos)?;
            if bm25_budget_remaining > 0 {
                let doc_cap = MAX_SNAPSHOT_BM25_DOC_BYTES.min(bm25_budget_remaining);
                let mut content = String::new();
                append_blob_bounded(&db.chunks, &content_blob, &mut content, doc_cap);
                if !content.is_empty() {
                    bm25_budget_remaining = bm25_budget_remaining.saturating_sub(content.len());
                    let uid = db.strings.resolve(user_id_str);
                    db.bm25.index_doc(
                        format!("mem:{id}"),
                        id.clone(),
                        "memory",
                        format!("mem:{uid}"),
                        content.trim_start(),
                    );
                }
            }
            db.memories.insert(
                id.clone(),
                InternalMemory {
                    id,
                    user_id_str,
                    content_blob,
                    vec_hash,
                    valid_from_ms,
                    valid_until_ms,
                    ingested_at_ms,
                    importance,
                },
            );
        }
        let edge_count = read_count(raw, &mut pos)?;
        for _ in 0..edge_count {
            let from_id = read_str(raw, &mut pos)?;
            let relation_id = varint::decode_u64(raw, &mut pos)? as u32;
            let to_id = read_str(raw, &mut pos)?;
            db.memory_edges.push(InternalMemoryEdge {
                from_id,
                relation_id,
                to_id,
            });
        }

        // 9. Frames
        let frame_count = read_count(raw, &mut pos)?;
        for _ in 0..frame_count {
            let h = read_hash(raw, &mut pos)?;
            let f_raw_len = varint::decode_u64(raw, &mut pos)? as u32;
            let width = varint::decode_u64(raw, &mut pos)? as u32;
            let height = varint::decode_u64(raw, &mut pos)? as u32;
            let format_id = varint::decode_u64(raw, &mut pos)? as u32;
            let ref_count = varint::decode_u64(raw, &mut pos)?;
            let enc_tag = read_u8(raw, &mut pos)?;
            let encoding = match enc_tag {
                0 => FrameEncoding::Full {
                    blob_hash: read_hash(raw, &mut pos)?,
                },
                1 => FrameEncoding::XorDelta {
                    base_hash: read_hash(raw, &mut pos)?,
                    delta_blob: read_hash(raw, &mut pos)?,
                    chain_depth: varint::decode_u64(raw, &mut pos)? as u16,
                },
                _ => return Err(DbError::Corruption(format!("unknown frame encoding {enc_tag}"))),
            };
            db.frames.insert(
                h,
                FrameEntry {
                    raw_len: f_raw_len,
                    width,
                    height,
                    format_id,
                    encoding,
                    ref_count,
                },
            );
        }

        // 10. Sensor frames (also reconstruct stream_last_state so subsequent appends delta-encode cleanly!)
        let sf_count = read_count(raw, &mut pos)?;
        let mut replay_state: HashMap<(u32, u32), (Vec<f32>, u32)> = HashMap::new();
        let mut cumulative_sensor_samples: usize = 0;
        for _ in 0..sf_count {
            let episode_id_str = varint::decode_u64(raw, &mut pos)? as u32;
            let modality_id = varint::decode_u64(raw, &mut pos)? as u32;
            let timestamp_ms = varint::decode_u64(raw, &mut pos)?;
            let dim_u64 = varint::decode_u64(raw, &mut pos)?;
            let dim_usize = usize::try_from(dim_u64)
                .map_err(|_| DbError::Corruption("sensor dim overflow".into()))?;
            let dim = u32::try_from(dim_u64)
                .map_err(|_| DbError::Corruption("sensor dim exceeds u32".into()))?;
            cumulative_sensor_samples = cumulative_sensor_samples
                .checked_add(dim_usize)
                .ok_or_else(|| {
                    DbError::PayloadTooLarge("sensor sample count overflowed usize".into())
                })?;
            if cumulative_sensor_samples > MAX_SNAPSHOT_SENSOR_SAMPLES {
                return Err(DbError::PayloadTooLarge(format!(
                    "snapshot sensor samples {cumulative_sensor_samples} exceed safety cap {MAX_SNAPSHOT_SENSOR_SAMPLES}"
                )));
            }
            let is_keyframe = read_u8(raw, &mut pos)? != 0;
            let mean = read_f32(raw, &mut pos)?;
            let min_val = read_f32(raw, &mut pos)?;
            let max_val = read_f32(raw, &mut pos)?;
            let encoded = read_bytes(raw, &mut pos)?;
            let key = (episode_id_str, modality_id);
            let vals = decode_sensor_values(
                is_keyframe,
                dim_usize,
                &encoded,
                replay_state.get(&key).map(|(v, _)| v.as_slice()),
            )?;
            let since_kf = if is_keyframe {
                0
            } else {
                replay_state.get(&key).map_or(0, |(_, c)| c + 1)
            };
            replay_state.insert(key, (vals, since_kf));
            db.sensor_logical_bytes += (dim as u64) * 4;
            db.sensor_stored_bytes += encoded.len() as u64;
            db.sensor_frames.push_back(CompressedSensorFrame {
                episode_id_str,
                modality_id,
                timestamp_ms,
                dim,
                is_keyframe,
                encoded,
                mean,
                min_val,
                max_val,
            });
        }
        db.sensor_last_state = replay_state;

        // 11. Checkpoint WAL watermark (v2; v1 defaults to 0)
        if version >= 2 {
            let ckpt_seq = varint::decode_u64(raw, &mut pos)?;
            db.checkpoint_wal_seq = ckpt_seq;
            db.wal_seq = ckpt_seq;
        }

        Ok(db)
    }

    /// Atomically save this database to a single `.tedge` file (exclusive temp -> `sync_all` -> `rename`).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn save_file(&self, path: impl AsRef<Path>) -> Result<usize> {
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = path.as_ref();
        let bytes = self.to_bytes()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let pid = std::process::id();
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.tedge.tmp.{}.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("edge"),
            pid,
            seq
        );
        let tmp_path = path.with_file_name(tmp_name);
        let write_res = (|| -> std::io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(bytes.len())
    }

    /// Open a `.tedge` snapshot file from disk (bounded read, rejects non-regular files & TOCTOU growth).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let file = fs::File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(DbError::InvalidArgument(
                ".tedge path must be a regular file".into(),
            ));
        }
        let max_bytes = (MAX_EDGE_SNAPSHOT_BYTES as u64) + 1024;
        if meta.len() > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                ".tedge file {} bytes exceeds safety cap",
                meta.len()
            )));
        }
        let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
        file.take(max_bytes + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                ".tedge file exceeded safety cap {max_bytes} bytes during read"
            )));
        }
        Self::from_bytes(&bytes)
    }

    /// Export all local spans as newline-delimited JSON (NDJSON) for cloud TrajectDB sync.
    pub fn export_spans_ndjson(&self) -> String {
        let mut out = String::new();
        for (i, s) in self.spans.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let mut m = BTreeMap::new();
            m.insert("span_id".into(), JsonValue::String(s.span_id.clone()));
            m.insert(
                "trace_id".into(),
                JsonValue::String(self.strings.resolve(s.trace_id_str).to_string()),
            );
            if let Some(ref p) = s.parent_span_id {
                m.insert("parent_span_id".into(), JsonValue::String(p.clone()));
            }
            m.insert(
                "name".into(),
                JsonValue::String(self.strings.resolve(s.name_id).to_string()),
            );
            m.insert(
                "kind".into(),
                JsonValue::String(self.strings.resolve(s.kind_id).to_string()),
            );
            if let Some(mid) = s.model_id {
                m.insert(
                    "model".into(),
                    JsonValue::String(self.strings.resolve(mid).to_string()),
                );
            }
            if let Some(tid) = s.tool_name_id {
                m.insert(
                    "tool_name".into(),
                    JsonValue::String(self.strings.resolve(tid).to_string()),
                );
            }
            if let Some(ta) = s.tool_args_blob
                && let Ok(txt) = self.chunks.get_string(&ta)
            {
                m.insert("tool_args".into(), JsonValue::String(txt));
            }
            if let Some(tr) = s.tool_result_blob
                && let Ok(txt) = self.chunks.get_string(&tr)
            {
                m.insert("tool_result".into(), JsonValue::String(txt));
            }
            m.insert(
                "status".into(),
                JsonValue::String(self.strings.resolve(s.status_id).to_string()),
            );
            if let Some(eb) = s.error_blob
                && let Ok(txt) = self.chunks.get_string(&eb)
            {
                m.insert("error_message".into(), JsonValue::String(txt));
            }
            m.insert("timestamp_ms".into(), JsonValue::Int(s.timestamp_ms as i64));
            m.insert("latency_ms".into(), JsonValue::Float(s.latency_ms));
            m.insert("input_tokens".into(), JsonValue::Int(s.input_tokens as i64));
            m.insert(
                "output_tokens".into(),
                JsonValue::Int(s.output_tokens as i64),
            );
            m.insert("cost_usd".into(), JsonValue::Float(s.cost_usd));
            if let Some(ob) = s.output_blob
                && let Ok(txt) = self.chunks.get_string(&ob)
            {
                m.insert("output_text".into(), JsonValue::String(txt));
            }
            if let Some(hh) = s.prompt_head_hash {
                let hex = hex_encode(&hh);
                m.insert("prompt_head_hash".into(), JsonValue::String(hex.clone()));
                if let Ok(msgs) = self.reconstruct_conversation(&hex) {
                    let arr: Vec<JsonValue> = msgs
                        .into_iter()
                        .map(|(role, content)| {
                            let mut obj = BTreeMap::new();
                            obj.insert("role".into(), JsonValue::String(role));
                            obj.insert("content".into(), JsonValue::String(content));
                            JsonValue::Object(obj)
                        })
                        .collect();
                    m.insert("messages".into(), JsonValue::Array(arr));
                }
            }
            let attrs = self.resolve_attrs(s.attrs_blob);
            if !attrs.is_empty() {
                m.insert("attrs".into(), JsonValue::Object(attrs));
            }
            out.push_str(&JsonValue::Object(m).to_canonical_string());
        }
        out
    }

    /// Import spans from NDJSON (one JSON span object per line), automatically deduplicating everything.
    pub fn import_spans_ndjson(&mut self, ndjson: &str) -> Result<usize> {
        let mut count = 0usize;
        for line in ndjson.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val = json::parse(trimmed)?;
            let span = parse_span_from_json(&val)?;
            self.ingest_span(span)?;
            count += 1;
        }
        Ok(count)
    }

    /// Return a stored vector (dequantized from SQ8 or exact f32 if enabled) by ID.
    pub fn get_vector(&self, id: &str) -> Option<Vec<f32>> {
        let doc = self.vectors.get(id)?;
        self.vector_pool.get(&doc.vec_hash).map(StoredVector::decode_f32)
    }

    // ── 11. Crash-Safe Append-Only `.tedge.wal` Micro-WAL ────────────────────────────────────────

    /// Enable or disable append-only micro-WAL recording for subsequent mutations.
    pub fn enable_wal(&mut self, enabled: bool) {
        self.wal_enabled = enabled;
    }

    /// Configure whether native `.tedge.wal` appends call `sync_data()` per frame.
    pub fn set_wal_sync(&mut self, sync: bool) {
        self.wal_sync = sync;
    }

    /// Configure the WAL byte threshold after which persistent DBs auto-checkpoint (default 4 MiB;
    /// set to `0` to disable automatic checkpointing).
    pub fn set_wal_checkpoint_threshold(&mut self, threshold_bytes: usize) {
        self.wal_checkpoint_threshold_bytes = threshold_bytes;
    }

    /// Return current micro-WAL state and recovery telemetry.
    pub fn wal_stats(&self) -> EdgeWalStats {
        #[cfg(not(target_arch = "wasm32"))]
        let persistent_file = self.native_wal.is_some();
        #[cfg(target_arch = "wasm32")]
        let persistent_file = false;
        let needs_checkpoint = self.wal_checkpoint_threshold_bytes > 0
            && self.wal_bytes_since_checkpoint >= self.wal_checkpoint_threshold_bytes as u64;
        EdgeWalStats {
            enabled: self.wal_enabled,
            persistent_file,
            sync_on_append: self.wal_sync,
            wal_seq: self.wal_seq,
            frames_since_checkpoint: self.wal_frames_since_checkpoint,
            bytes_since_checkpoint: self.wal_bytes_since_checkpoint,
            checkpoint_threshold_bytes: self.wal_checkpoint_threshold_bytes,
            needs_checkpoint,
            total_checkpoints: self.wal_total_checkpoints,
            recovered_frames: self.wal_recovered_frames,
            truncated_tail_bytes: self.wal_truncated_tail_bytes,
            last_error: self.wal_last_error.clone(),
        }
    }

    /// Return the sibling `.wal` path for a `.tedge` database path (e.g. `foo.tedge` -> `foo.tedge.wal`).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn wal_path_for(path: impl AsRef<Path>) -> PathBuf {
        let mut os = path.as_ref().as_os_str().to_os_string();
        os.push(".wal");
        PathBuf::from(os)
    }

    /// Open (or create) a crash-safe persistent database backed by `<path>` (`.tedge` snapshot)
    /// and `<path>.wal` (append-only CRC32C-framed micro-WAL with automatic torn-tail recovery).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_persistent(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_persistent_with_options(path, false, DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES)
    }

    /// Open a persistent `.tedge` + `.tedge.wal` database with explicit `fsync` and auto-checkpoint settings.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_persistent_with_options(
        path: impl AsRef<Path>,
        wal_sync: bool,
        checkpoint_threshold_bytes: usize,
    ) -> Result<Self> {
        let db_path = path.as_ref().to_path_buf();
        let wal_path = Self::wal_path_for(&db_path);
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut db = if db_path.exists() && fs::metadata(&db_path)?.len() > 0 {
            Self::open_file(&db_path)?
        } else {
            let fresh = Self::new();
            fresh.save_file(&db_path)?;
            fresh
        };

        if wal_path.exists() {
            let wal_bytes = read_file_bounded(&wal_path, MAX_EDGE_SNAPSHOT_BYTES + 1024)?;
            let rep = db.apply_wal_bytes(&wal_bytes)?;
            db.wal_buf.clear();
            db.wal_recovered_frames = rep.frames_replayed;
            db.wal_truncated_tail_bytes = rep.truncated_tail_bytes as u64;
            db.wal_frames_since_checkpoint = rep.frames_replayed;
            if rep.frames_replayed == 0
                && !wal_bytes.is_empty()
                && rep.last_seq <= db.checkpoint_wal_seq
            {
                let f = fs::OpenOptions::new().write(true).open(&wal_path)?;
                f.set_len(0)?;
                f.sync_all()?;
                db.wal_bytes_since_checkpoint = 0;
            } else {
                db.wal_bytes_since_checkpoint = rep.valid_bytes as u64;
                if rep.truncated_tail_bytes > 0 {
                    let f = fs::OpenOptions::new().write(true).open(&wal_path)?;
                    f.set_len(rep.valid_bytes as u64)?;
                    f.sync_all()?;
                }
            }
        }

        let mut wal_file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&wal_path)?;
        let len = wal_file.seek(SeekFrom::End(0))?;
        db.wal_bytes_since_checkpoint = len;
        db.wal_enabled = true;
        db.wal_sync = wal_sync;
        db.wal_checkpoint_threshold_bytes = checkpoint_threshold_bytes;
        db.native_wal = Some(NativeWalState {
            db_path,
            wal_path,
            file: Some(wal_file),
        });
        Ok(db)
    }

    /// Flush & `sync_data()` the active native `.tedge.wal` file descriptor.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sync_wal(&mut self) -> Result<()> {
        if let Some(ref mut nw) = self.native_wal
            && let Some(ref mut f) = nw.file
        {
            f.sync_data()?;
        }
        Ok(())
    }

    /// Append a CRC32C-framed micro-WAL record `[TDWF][seq:u64][op_tag:u8][len:u32][crc32c:u32][payload]`.
    pub fn append_wal_frame(&mut self, op_tag: u8, payload: &[u8]) -> Result<u64> {
        match self.append_wal_frame_inner(op_tag, payload) {
            Ok(seq) => Ok(seq),
            Err(e) => {
                self.wal_last_error = Some(e.to_string());
                Err(e)
            }
        }
    }

    fn append_wal_frame_inner(&mut self, op_tag: u8, payload: &[u8]) -> Result<u64> {
        if !self.wal_enabled || self.wal_replaying {
            return Ok(self.wal_seq);
        }
        if payload.len() > MAX_EDGE_WAL_FRAME_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "WAL frame {} bytes exceeds max {}",
                payload.len(),
                MAX_EDGE_WAL_FRAME_BYTES
            )));
        }
        let seq = self
            .wal_seq
            .checked_add(1)
            .ok_or_else(|| DbError::Corruption("WAL sequence overflow".into()))?;

        let payload_len = payload.len() as u32;
        let mut hdr = [0u8; EDGE_WAL_FRAME_HEADER_BYTES];
        hdr[0..4].copy_from_slice(&EDGE_WAL_FRAME_MAGIC);
        hdr[4..12].copy_from_slice(&seq.to_le_bytes());
        hdr[12] = op_tag;
        hdr[13..17].copy_from_slice(&payload_len.to_le_bytes());
        let crc = crc32c_append(crc32c(&hdr[4..17]), payload);
        hdr[17..21].copy_from_slice(&crc.to_le_bytes());

        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref mut nw) = self.native_wal {
            let need_header = self.wal_bytes_since_checkpoint == 0;
            let mut buf = Vec::with_capacity(
                (if need_header { 5 } else { 0 }) + EDGE_WAL_FRAME_HEADER_BYTES + payload.len(),
            );
            if need_header {
                buf.extend_from_slice(&EDGE_WAL_MAGIC);
                buf.push(EDGE_WAL_VERSION);
            }
            buf.extend_from_slice(&hdr);
            buf.extend_from_slice(payload);

            if nw.file.is_none() {
                let mut f = fs::OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(false)
                    .open(&nw.wal_path)?;
                f.seek(SeekFrom::End(0))?;
                nw.file = Some(f);
            }
            if let Some(ref mut f) = nw.file {
                f.write_all(&buf)?;
                if self.wal_sync {
                    f.sync_data()?;
                }
            }
            self.wal_seq = seq;
            self.wal_bytes_since_checkpoint = self
                .wal_bytes_since_checkpoint
                .saturating_add(buf.len() as u64);
            self.wal_frames_since_checkpoint = self.wal_frames_since_checkpoint.saturating_add(1);
            if self.wal_checkpoint_threshold_bytes > 0
                && self.wal_bytes_since_checkpoint >= self.wal_checkpoint_threshold_bytes as u64
            {
                self.checkpoint()?;
            }
            return Ok(seq);
        }

        if self.wal_buf.is_empty() {
            self.wal_buf.extend_from_slice(&EDGE_WAL_MAGIC);
            self.wal_buf.push(EDGE_WAL_VERSION);
        }
        self.wal_buf.extend_from_slice(&hdr);
        self.wal_buf.extend_from_slice(payload);
        self.wal_seq = seq;
        self.wal_bytes_since_checkpoint = self.wal_buf.len() as u64;
        self.wal_frames_since_checkpoint = self.wal_frames_since_checkpoint.saturating_add(1);
        Ok(seq)
    }

    /// Export uncommitted micro-WAL bytes (`TEDW\x01` + `TDWF` frames) for browser OPFS/IndexedDB
    /// incremental persistence or remote replication.
    pub fn export_wal_bytes(&self) -> Vec<u8> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref nw) = self.native_wal
            && let Ok(bytes) = read_file_bounded(&nw.wal_path, MAX_EDGE_SNAPSHOT_BYTES + 1024)
        {
            return bytes;
        }
        self.wal_buf.clone()
    }

    /// Replay a micro-WAL byte stream (`TEDW\x01`), verifying every frame's magic, 32 MiB cap,
    /// checked bounds, and CRC32C checksum. Stops cleanly at a truncated or corrupt trailing frame
    /// (power-loss torn-tail recovery) without losing any prior committed frames.
    pub fn apply_wal_bytes(&mut self, bytes: &[u8]) -> Result<EdgeWalReplayReport> {
        if bytes.is_empty() {
            return Ok(EdgeWalReplayReport {
                frames_replayed: 0,
                valid_bytes: 0,
                truncated_tail_bytes: 0,
                last_seq: self.wal_seq,
            });
        }
        if bytes.len() < 5 {
            // Torn file header from mid-write power loss -> recover cleanly at offset 0.
            return Ok(EdgeWalReplayReport {
                frames_replayed: 0,
                valid_bytes: 0,
                truncated_tail_bytes: bytes.len(),
                last_seq: self.wal_seq,
            });
        }
        if bytes[0..4] != EDGE_WAL_MAGIC {
            return Err(DbError::Corruption("invalid .tedge.wal magic bytes".into()));
        }
        if bytes[4] != EDGE_WAL_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported .tedge.wal version {}",
                bytes[4]
            )));
        }

        #[cfg(not(target_arch = "wasm32"))]
        let retain_in_mem = self.native_wal.is_none();
        #[cfg(target_arch = "wasm32")]
        let retain_in_mem = true;

        let mut seen_span_ids: HashSet<String> =
            self.spans.iter().map(|s| s.span_id.clone()).collect();
        let prev_replaying = self.wal_replaying;
        self.wal_replaying = true;
        let mut pos = 5usize;
        let mut frames_replayed = 0u64;
        let mut last_seq = self.wal_seq;
        let mut truncated_tail_bytes = 0usize;

        while pos < bytes.len() {
            let rem = bytes.len() - pos;
            if rem < EDGE_WAL_FRAME_HEADER_BYTES || bytes[pos..pos + 4] != EDGE_WAL_FRAME_MAGIC {
                truncated_tail_bytes = rem;
                break;
            }
            let seq = u64::from_le_bytes(bytes[pos + 4..pos + 12].try_into().unwrap());
            let op_tag = bytes[pos + 12];
            let payload_len =
                u32::from_le_bytes(bytes[pos + 13..pos + 17].try_into().unwrap()) as usize;
            let expected_crc = u32::from_le_bytes(bytes[pos + 17..pos + 21].try_into().unwrap());

            if payload_len > MAX_EDGE_WAL_FRAME_BYTES {
                truncated_tail_bytes = rem;
                break;
            }
            let Some(payload_start) = pos.checked_add(EDGE_WAL_FRAME_HEADER_BYTES) else {
                truncated_tail_bytes = rem;
                break;
            };
            let Some(frame_end) = payload_start.checked_add(payload_len) else {
                truncated_tail_bytes = rem;
                break;
            };
            if frame_end > bytes.len() {
                truncated_tail_bytes = rem;
                break;
            }

            let payload = &bytes[payload_start..frame_end];
            let actual_crc = crc32c_append(crc32c(&bytes[pos + 4..pos + 17]), payload);
            if actual_crc != expected_crc {
                truncated_tail_bytes = rem;
                break;
            }

            if seq <= self.checkpoint_wal_seq {
                last_seq = last_seq.max(seq);
                pos = frame_end;
                continue;
            }

            if let Err(e) = self.replay_wal_op(op_tag, payload, &mut seen_span_ids) {
                self.wal_replaying = prev_replaying;
                return Err(e);
            }

            if retain_in_mem {
                if self.wal_buf.is_empty() {
                    self.wal_buf.extend_from_slice(&EDGE_WAL_MAGIC);
                    self.wal_buf.push(EDGE_WAL_VERSION);
                }
                self.wal_buf.extend_from_slice(&bytes[pos..frame_end]);
                self.wal_bytes_since_checkpoint = self.wal_buf.len() as u64;
                self.wal_frames_since_checkpoint =
                    self.wal_frames_since_checkpoint.saturating_add(1);
            }

            frames_replayed += 1;
            last_seq = last_seq.max(seq);
            self.wal_seq = self.wal_seq.max(seq);
            pos = frame_end;
        }

        self.wal_replaying = prev_replaying;
        self.wal_recovered_frames = self.wal_recovered_frames.saturating_add(frames_replayed);
        self.wal_truncated_tail_bytes = self
            .wal_truncated_tail_bytes
            .saturating_add(truncated_tail_bytes as u64);

        Ok(EdgeWalReplayReport {
            frames_replayed,
            valid_bytes: pos,
            truncated_tail_bytes,
            last_seq,
        })
    }

    fn replay_wal_op(
        &mut self,
        op_tag: u8,
        payload: &[u8],
        seen_span_ids: &mut HashSet<String>,
    ) -> Result<()> {
        let mut pos = 0usize;
        match op_tag {
            WAL_OP_INGEST_SPAN => {
                let span_id = read_str(payload, &mut pos)?;
                let trace_id = read_str(payload, &mut pos)?;
                let ts = varint::decode_u64(payload, &mut pos)?;
                let meta = decode_span_meta_wal(payload, &mut pos)?;
                let has_messages = read_u8(payload, &mut pos)? != 0;
                let (prompt_head_hash, last_msg_snippet) = if has_messages {
                    let prefix_head = read_opt_hash(payload, &mut pos)?;
                    let tail_cnt = read_count(payload, &mut pos)?;
                    let mut tail = Vec::with_capacity(tail_cnt.min(MAX_INITIAL_CAPACITY));
                    for _ in 0..tail_cnt {
                        let r = read_str(payload, &mut pos)?;
                        let c = read_str(payload, &mut pos)?;
                        tail.push((r, c));
                    }
                    if !span_id.is_empty() && seen_span_ids.contains(&span_id) {
                        return Ok(());
                    }
                    let (head, snip) =
                        self.intern_message_chain_from_prefix(&trace_id, &span_id, prefix_head, &tail)?;
                    let has_any = prefix_head.is_some() || !tail.is_empty();
                    (if has_any { Some(head) } else { None }, snip)
                } else {
                    let ph = read_opt_hash(payload, &mut pos)?;
                    if !span_id.is_empty() && seen_span_ids.contains(&span_id) {
                        return Ok(());
                    }
                    (ph, None)
                };
                if !span_id.is_empty() {
                    seen_span_ids.insert(span_id.clone());
                }
                let _ = self.alloc_seq();
                self.push_span_record(span_id, trace_id, ts, meta, prompt_head_hash, last_msg_snippet);
                Ok(())
            }
            WAL_OP_INGEST_MESSAGES => {
                let span_id = read_str(payload, &mut pos)?;
                let trace_id = read_str(payload, &mut pos)?;
                let ts = varint::decode_u64(payload, &mut pos)?;
                let prefix_head = read_opt_hash(payload, &mut pos)?;
                let tail_cnt = read_count(payload, &mut pos)?;
                let mut tail = Vec::with_capacity(tail_cnt.min(MAX_INITIAL_CAPACITY));
                for _ in 0..tail_cnt {
                    let r = read_str(payload, &mut pos)?;
                    let c = read_str(payload, &mut pos)?;
                    tail.push((r, c));
                }
                let mut meta = decode_span_meta_wal(payload, &mut pos)?;
                if meta.name.is_none() {
                    meta.name = Some("llm.chat".into());
                }
                if !span_id.is_empty() && seen_span_ids.contains(&span_id) {
                    return Ok(());
                }
                let (head, snip) =
                    self.intern_message_chain_from_prefix(&trace_id, &span_id, prefix_head, &tail)?;
                let has_any = prefix_head.is_some() || !tail.is_empty();
                if !span_id.is_empty() {
                    seen_span_ids.insert(span_id.clone());
                }
                let _ = self.alloc_seq();
                self.push_span_record(
                    span_id,
                    trace_id,
                    ts,
                    meta,
                    if has_any { Some(head) } else { None },
                    snip,
                );
                Ok(())
            }
            WAL_OP_PUT_BLOB => {
                let mode = read_u8(payload, &mut pos)?;
                if mode == 0 {
                    let h = read_hash(payload, &mut pos)?;
                    if let Some(recipe) = self.chunks.blobs.get_mut(&h) {
                        recipe.ref_count += 1;
                        let rlen = recipe.raw_len;
                        let chs = recipe.chunk_hashes.clone();
                        self.chunks.logical_bytes += rlen;
                        self.chunks.total_chunk_refs += chs.len() as u64;
                        for ch in chs {
                            if let Some(c) = self.chunks.chunks.get_mut(&ch) {
                                c.ref_count += 1;
                            }
                        }
                    }
                } else if mode == 1 {
                    let raw_len = usize::try_from(varint::decode_u64(payload, &mut pos)?)
                        .map_err(|_| DbError::Corruption("WAL blob len overflow".into()))?;
                    if raw_len > MAX_EDGE_WAL_FRAME_BYTES {
                        return Err(DbError::PayloadTooLarge("WAL blob exceeds frame cap".into()));
                    }
                    let comp = read_bytes(payload, &mut pos)?;
                    let raw = lz4::decompress_bounded(&comp, raw_len)?;
                    self.chunks.put(&raw);
                } else {
                    return Err(DbError::Corruption("unknown WAL put_blob mode".into()));
                }
                Ok(())
            }
            WAL_OP_PUT_FRAME => {
                let mode = read_u8(payload, &mut pos)?;
                match mode {
                    0 => {
                        let fh = read_hash(payload, &mut pos)?;
                        let fmt = read_str(payload, &mut pos)?;
                        self.strings.intern(&fmt);
                        if let Some(e) = self.frames.get_mut(&fh) {
                            e.ref_count += 1;
                            self.frame_logical_bytes += e.raw_len as u64;
                        }
                        Ok(())
                    }
                    1 => {
                        let width = varint::decode_u64(payload, &mut pos)? as u32;
                        let height = varint::decode_u64(payload, &mut pos)? as u32;
                        let fmt = read_str(payload, &mut pos)?;
                        let raw_len = usize::try_from(varint::decode_u64(payload, &mut pos)?)
                            .map_err(|_| DbError::Corruption("WAL frame len overflow".into()))?;
                        if raw_len > MAX_EDGE_WAL_FRAME_BYTES {
                            return Err(DbError::PayloadTooLarge("WAL frame exceeds cap".into()));
                        }
                        let comp = read_bytes(payload, &mut pos)?;
                        let raw = lz4::decompress_bounded(&comp, raw_len)?;
                        let _ = self.put_frame(&raw, None, width, height, &fmt)?;
                        Ok(())
                    }
                    2 => {
                        let base_hash = read_hash(payload, &mut pos)?;
                        let width = varint::decode_u64(payload, &mut pos)? as u32;
                        let height = varint::decode_u64(payload, &mut pos)? as u32;
                        let fmt = read_str(payload, &mut pos)?;
                        let raw_len = usize::try_from(varint::decode_u64(payload, &mut pos)?)
                            .map_err(|_| DbError::Corruption("WAL frame delta len overflow".into()))?;
                        if raw_len > MAX_EDGE_WAL_FRAME_BYTES {
                            return Err(DbError::PayloadTooLarge("WAL frame delta exceeds cap".into()));
                        }
                        let comp = read_bytes(payload, &mut pos)?;
                        let xor_buf = lz4::decompress_bounded(&comp, raw_len)?;
                        let mut full = self.reconstruct_frame_bytes(&base_hash)?;
                        if full.len() != xor_buf.len() {
                            return Err(DbError::Corruption("WAL frame delta len mismatch".into()));
                        }
                        for (b, x) in full.iter_mut().zip(xor_buf.iter()) {
                            *b ^= *x;
                        }
                        let base_hex = hex_encode(&base_hash);
                        let _ = self.put_frame(&full, Some(&base_hex), width, height, &fmt)?;
                        Ok(())
                    }
                    _ => Err(DbError::Corruption("unknown WAL put_frame mode".into())),
                }
            }
            WAL_OP_UPSERT_VECTOR => {
                let id = read_str(payload, &mut pos)?;
                let namespace = read_str(payload, &mut pos)?;
                let vec = read_f32_slice(payload, &mut pos)?;
                let text = read_opt_str(payload, &mut pos)?;
                let meta = if read_u8(payload, &mut pos)? != 0 {
                    let s = read_str(payload, &mut pos)?;
                    match json::parse(&s)? {
                        JsonValue::Object(m) => m,
                        _ => BTreeMap::new(),
                    }
                } else {
                    BTreeMap::new()
                };
                self.upsert_vector(&id, &namespace, &vec, text.as_deref(), meta)
            }
            WAL_OP_REMEMBER => {
                let id = read_str(payload, &mut pos)?;
                let user_id = read_str(payload, &mut pos)?;
                let content = read_str(payload, &mut pos)?;
                let embedding = if read_u8(payload, &mut pos)? != 0 {
                    Some(read_f32_slice(payload, &mut pos)?)
                } else {
                    None
                };
                let valid_from_ms = varint::decode_u64(payload, &mut pos)?;
                let ingested_at_ms = varint::decode_u64(payload, &mut pos)?;
                let importance = read_f32(payload, &mut pos)?;
                self.remember_with_ingested_at(
                    &id,
                    &user_id,
                    &content,
                    embedding,
                    valid_from_ms,
                    ingested_at_ms,
                    importance,
                )
            }
            WAL_OP_INVALIDATE_MEMORY => {
                let id = read_str(payload, &mut pos)?;
                let invalid_at_ms = varint::decode_u64(payload, &mut pos)?;
                let _ = self.invalidate_memory(&id, invalid_at_ms);
                Ok(())
            }
            WAL_OP_ADD_MEMORY_EDGE => {
                let from_id = read_str(payload, &mut pos)?;
                let relation = read_str(payload, &mut pos)?;
                let to_id = read_str(payload, &mut pos)?;
                self.add_memory_edge(&from_id, &relation, &to_id);
                Ok(())
            }
            WAL_OP_INGEST_SENSOR_FRAME => {
                let episode_id = read_str(payload, &mut pos)?;
                let ts = varint::decode_u64(payload, &mut pos)?;
                let modality = read_str(payload, &mut pos)?;
                let vals = read_f32_slice(payload, &mut pos)?;
                self.ingest_sensor_frame(&episode_id, ts, &modality, vals);
                Ok(())
            }
            _ => Err(DbError::Corruption(format!("unknown WAL op_tag {op_tag}"))),
        }
    }

    #[inline(never)]
    fn push_span_record(
        &mut self,
        span_id: String,
        trace_id: String,
        ts: u64,
        meta: EdgeSpanMeta,
        prompt_head_hash: Option<[u8; 32]>,
        last_msg_snippet: Option<String>,
    ) {
        let trace_id_str = self.strings.intern(&trace_id);
        let name_str = meta.name.as_deref().unwrap_or("span");
        let name_id = self.strings.intern(name_str);
        let kind_str = meta.kind.as_deref().unwrap_or("llm");
        let kind_id = self.strings.intern(kind_str);
        let model_id = meta
            .model
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|m| self.strings.intern(m));
        let tool_name_id = meta
            .tool_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|t| self.strings.intern(t));
        let status_str = meta.status.as_deref().unwrap_or("ok");
        let status_id = self.strings.intern(status_str);

        let tool_args_blob = self.intern_optional_text(meta.tool_args.as_deref());
        let tool_result_blob = self.intern_optional_text(meta.tool_result.as_deref());
        let error_blob = self.intern_optional_text(meta.error_message.as_deref());
        let output_blob = self.intern_optional_text(meta.output_text.as_deref());
        let attrs_blob = self.intern_attrs(&meta.attrs);

        let mut search_buf = String::from(name_str);
        if let Some(ref tn) = meta.tool_name {
            search_buf.push(' ');
            search_buf.push_str(tn);
        }
        if let Some(ref err) = meta.error_message {
            search_buf.push(' ');
            search_buf.push_str(err);
        }
        if let Some(ref out) = meta.output_text {
            search_buf.push(' ');
            search_buf.push_str(out);
        }
        if let Some(ref tr) = meta.tool_result {
            search_buf.push(' ');
            search_buf.push_str(tr);
        }
        if let Some(ref msg) = last_msg_snippet {
            search_buf.push(' ');
            search_buf.push_str(msg);
        }
        self.bm25.index_doc(
            format!("span:{span_id}"),
            span_id.clone(),
            "span",
            "spans".to_string(),
            &search_buf,
        );

        let idx = self.spans.len();
        self.spans.push(InternalSpan {
            span_id,
            trace_id_str,
            parent_span_id: meta.parent_span_id,
            name_id,
            kind_id,
            model_id,
            tool_name_id,
            tool_args_blob,
            tool_result_blob,
            status_id,
            error_blob,
            timestamp_ms: ts,
            latency_ms: meta.latency_ms,
            input_tokens: meta.input_tokens,
            output_tokens: meta.output_tokens,
            cost_usd: meta.cost_usd,
            prompt_head_hash,
            output_blob,
            attrs_blob,
        });
        self.trace_spans.entry(trace_id).or_default().push(idx);
    }

    /// Atomically compact the current state into `.tedge` (temp file + `create_new` + `sync_all`
    /// + `rename` on native) and truncate `.tedge.wal` (or reset the in-memory WAL buffer on WASM).
    pub fn checkpoint(&mut self) -> Result<EdgeCheckpointReport> {
        let cleared_bytes = self.wal_bytes_since_checkpoint;
        let cleared_frames = self.wal_frames_since_checkpoint;
        let prev_checkpoint_wal_seq = self.checkpoint_wal_seq;
        self.checkpoint_wal_seq = self.checkpoint_wal_seq.max(self.wal_seq);

        #[cfg(not(target_arch = "wasm32"))]
        let snapshot_bytes = if let Some((db_path, wal_path)) = self
            .native_wal
            .as_ref()
            .map(|nw| (nw.db_path.clone(), nw.wal_path.clone()))
        {
            let written = match self.save_file(&db_path) {
                Ok(w) => w,
                Err(e) => {
                    self.checkpoint_wal_seq = prev_checkpoint_wal_seq;
                    return Err(e);
                }
            };
            if let Some(ref mut nw) = self.native_wal {
                // Drop old descriptor, truncate WAL atomically, fsync, and reopen at offset 0.
                nw.file = None;
                let mut f = fs::OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(true)
                    .open(&wal_path)?;
                f.set_len(0)?;
                f.sync_all()?;
                f.seek(SeekFrom::Start(0))?;
                nw.file = Some(f);
            }
            written
        } else {
            match self.to_bytes() {
                Ok(b) => b.len(),
                Err(e) => {
                    self.checkpoint_wal_seq = prev_checkpoint_wal_seq;
                    return Err(e);
                }
            }
        };

        #[cfg(target_arch = "wasm32")]
        let snapshot_bytes = match self.to_bytes() {
            Ok(b) => b.len(),
            Err(e) => {
                self.checkpoint_wal_seq = prev_checkpoint_wal_seq;
                return Err(e);
            }
        };

        self.wal_buf.clear();
        self.wal_bytes_since_checkpoint = 0;
        self.wal_frames_since_checkpoint = 0;
        self.wal_last_error = None;
        self.wal_total_checkpoints = self.wal_total_checkpoints.saturating_add(1);

        Ok(EdgeCheckpointReport {
            snapshot_bytes,
            wal_bytes_cleared: cleared_bytes,
            wal_frames_cleared: cleared_frames,
            total_checkpoints: self.wal_total_checkpoints,
        })
    }

    // ── 12. Bidirectional BLAKE3 Merkle-Hash Delta Sync (`Edge <-> Cloud`) ───────────────────────

    /// Build a compact sync manifest advertising all locally stored BLAKE3 chunk hashes,
    /// Merkle conversation heads, span IDs, memory IDs, and monotonic sync sequence.
    pub fn sync_manifest(&self) -> EdgeSyncManifest {
        let mut chunk_hashes: Vec<String> =
            self.chunks.chunks.keys().map(|h| hex_encode(h)).collect();
        chunk_hashes.sort();

        let mut head_set: HashSet<[u8; 32]> = HashSet::new();
        for s in &self.spans {
            if let Some(h) = s.prompt_head_hash {
                head_set.insert(h);
            }
        }
        let mut merkle_heads: Vec<String> = head_set.iter().map(|h| hex_encode(h)).collect();
        merkle_heads.sort();

        let span_ids: Vec<String> = self.spans.iter().map(|s| s.span_id.clone()).collect();
        let memory_ids: Vec<String> = self.memories.keys().cloned().collect();

        EdgeSyncManifest {
            chunk_hashes,
            merkle_heads,
            span_ids,
            memory_ids,
            sync_seq: self.next_seq,
        }
    }

    /// Package ONLY chunks whose BLAKE3 hash is NOT in `remote_known_chunk_hashes` (still
    /// LZ4-compressed!) plus only new spans, Merkle nodes, memories, and edges since `since_span_count`.
    pub fn build_sync_delta(
        &self,
        remote_known_chunk_hashes: &HashSet<String>,
        since_span_count: usize,
    ) -> EdgeSyncDelta {
        let start_idx = since_span_count.min(self.spans.len());

        // 1. Only missing chunks (still LZ4-compressed — zero re-compression & zero re-transmission!)
        let mut chunk_keys: Vec<&[u8; 32]> = self.chunks.chunks.keys().collect();
        chunk_keys.sort();
        let mut new_chunk_set: HashSet<[u8; 32]> = HashSet::new();
        let mut chunks = Vec::new();
        for k in chunk_keys {
            let hex = hex_encode(k);
            if !remote_known_chunk_hashes.contains(&hex) {
                let c = &self.chunks.chunks[k];
                new_chunk_set.insert(*k);
                chunks.push(EdgeSyncChunk {
                    hash: hex,
                    raw_len: c.raw_len,
                    lz4_bytes: c.compressed.clone(),
                });
            }
        }

        // 2. Determine Merkle nodes already reachable before `start_idx` so we only ship new nodes!
        let mut old_nodes: HashSet<[u8; 32]> = HashSet::new();
        for s in &self.spans[..start_idx] {
            let mut curr = s.prompt_head_hash;
            while let Some(h) = curr {
                if !old_nodes.insert(h) {
                    break;
                }
                curr = self.merkle_nodes.get(&h).and_then(|n| n.parent);
            }
        }

        let mut needed_node_hashes: HashSet<[u8; 32]> = HashSet::new();
        if start_idx == 0 {
            for &h in self.merkle_nodes.keys() {
                needed_node_hashes.insert(h);
            }
        } else {
            for s in &self.spans[start_idx..] {
                let mut curr = s.prompt_head_hash;
                while let Some(h) = curr {
                    if old_nodes.contains(&h) || !needed_node_hashes.insert(h) {
                        break;
                    }
                    curr = self.merkle_nodes.get(&h).and_then(|n| n.parent);
                }
            }
        }

        let mut node_list: Vec<([u8; 32], &MerkleNode)> = needed_node_hashes
            .iter()
            .filter_map(|h| self.merkle_nodes.get(h).map(|n| (*h, n)))
            .collect();
        node_list.sort_by(|a, b| a.1.depth.cmp(&b.1.depth).then_with(|| a.0.cmp(&b.0)));

        let mut referenced_blobs: HashSet<[u8; 32]> = HashSet::new();
        let mut merkle_nodes = Vec::with_capacity(node_list.len());
        for (h, n) in node_list {
            referenced_blobs.insert(n.content_blob);
            merkle_nodes.push(EdgeSyncMerkleNode {
                hash: hex_encode(&h),
                parent: n.parent.as_ref().map(|x| hex_encode(x)),
                depth: n.depth,
                role: self.strings.resolve(n.role_id).to_string(),
                content_blob: hex_encode(&n.content_blob),
                raw_len: n.raw_len,
                token_est: n.token_est,
            });
        }

        // 3. New spans since `start_idx` (referencing content blobs by hash — zero payload duplication!)
        let mut spans = Vec::with_capacity(self.spans.len() - start_idx);
        for s in &self.spans[start_idx..] {
            for b in [
                s.tool_args_blob,
                s.tool_result_blob,
                s.error_blob,
                s.output_blob,
                s.attrs_blob,
            ]
            .into_iter()
            .flatten()
            {
                referenced_blobs.insert(b);
            }
            spans.push(EdgeSyncSpan {
                span_id: s.span_id.clone(),
                trace_id: self.strings.resolve(s.trace_id_str).to_string(),
                parent_span_id: s.parent_span_id.clone(),
                name: self.strings.resolve(s.name_id).to_string(),
                kind: self.strings.resolve(s.kind_id).to_string(),
                model: s.model_id.map(|id| self.strings.resolve(id).to_string()),
                tool_name: s.tool_name_id.map(|id| self.strings.resolve(id).to_string()),
                tool_args_blob: s.tool_args_blob.as_ref().map(|x| hex_encode(x)),
                tool_result_blob: s.tool_result_blob.as_ref().map(|x| hex_encode(x)),
                status: self.strings.resolve(s.status_id).to_string(),
                error_blob: s.error_blob.as_ref().map(|x| hex_encode(x)),
                timestamp_ms: s.timestamp_ms,
                latency_ms: s.latency_ms,
                input_tokens: s.input_tokens,
                output_tokens: s.output_tokens,
                cost_usd: s.cost_usd,
                prompt_head_hash: s.prompt_head_hash.as_ref().map(|x| hex_encode(x)),
                output_blob: s.output_blob.as_ref().map(|x| hex_encode(x)),
                attrs_blob: s.attrs_blob.as_ref().map(|x| hex_encode(x)),
            });
        }

        // 4. Memories & edges (metadata only — content text rides via deduplicated ChunkPool!)
        let mut memories = Vec::with_capacity(self.memories.len());
        for m in self.memories.values() {
            referenced_blobs.insert(m.content_blob);
            memories.push(EdgeSyncMemory {
                id: m.id.clone(),
                user_id: self.strings.resolve(m.user_id_str).to_string(),
                content_blob: hex_encode(&m.content_blob),
                content_override: None,
                embedding: m
                    .vec_hash
                    .and_then(|vh| self.vector_pool.get(&vh).map(StoredVector::decode_f32)),
                valid_from_ms: m.valid_from_ms,
                valid_until_ms: m.valid_until_ms,
                ingested_at_ms: m.ingested_at_ms,
                importance: m.importance,
            });
        }
        let memory_edges: Vec<EdgeMemoryEdge> = self
            .memory_edges
            .iter()
            .map(|e| EdgeMemoryEdge {
                from_id: e.from_id.clone(),
                relation: self.strings.resolve(e.relation_id).to_string(),
                to_id: e.to_id.clone(),
            })
            .collect();

        // 5. Blob recipes: include blobs that contain at least one newly shipped chunk OR
        // multi-chunk blobs referenced by newly shipped items (single-chunk known blobs auto-resolve!).
        let mut blob_keys: Vec<&[u8; 32]> = self.chunks.blobs.keys().collect();
        blob_keys.sort();
        let mut blobs = Vec::new();
        for k in blob_keys {
            let b = &self.chunks.blobs[k];
            let has_new_chunk = b.chunk_hashes.iter().any(|ch| new_chunk_set.contains(ch));
            let is_referenced_multichunk = b.chunk_hashes.len() > 1 && referenced_blobs.contains(k);
            if has_new_chunk || is_referenced_multichunk {
                blobs.push(EdgeSyncBlob {
                    hash: hex_encode(k),
                    raw_len: b.raw_len,
                    chunk_hashes: b.chunk_hashes.iter().map(|x| hex_encode(x)).collect(),
                });
            }
        }

        EdgeSyncDelta {
            sync_seq: self.next_seq,
            from_span_count: start_idx,
            chunks,
            blobs,
            merkle_nodes,
            spans,
            memories,
            memory_edges,
        }
    }

    fn ensure_blob_recipe_present(&mut self, blob_hash: [u8; 32]) -> Result<()> {
        if self.chunks.blobs.contains_key(&blob_hash) {
            return Ok(());
        }
        if let Some(ch) = self.chunks.chunks.get(&blob_hash) {
            let raw_len = ch.raw_len as u64;
            self.chunks.blobs.insert(
                blob_hash,
                BlobRecipe {
                    raw_len,
                    chunk_hashes: vec![blob_hash],
                    ref_count: 1,
                },
            );
            return Ok(());
        }
        if blob_hash == blake3::hash(b"") {
            self.chunks.blobs.insert(
                blob_hash,
                BlobRecipe {
                    raw_len: 0,
                    chunk_hashes: Vec::new(),
                    ref_count: 1,
                },
            );
            return Ok(());
        }
        Err(DbError::Corruption("sync delta references missing blob".into()))
    }

    /// Atomically verify and idempotently apply an incoming `EdgeSyncDelta`.
    /// Strictly 2-phase atomic: validates ALL chunks, blob recipes (`BLAKE3(concat(chunks)) == bh`),
    /// Merkle nodes (`TEDG-NODE\0` BLAKE3 + parent existence + acyclicity), spans (deduping within
    /// the delta + blob references), and memories (blob references + finite vectors) BEFORE mutating
    /// any state in `self`.
    pub fn apply_sync_delta(&mut self, delta: &EdgeSyncDelta) -> Result<EdgeSyncApplyResult> {
        if delta.chunks.len() > MAX_SYNC_DELTA_ITEMS
            || delta.blobs.len() > MAX_SYNC_DELTA_ITEMS
            || delta.merkle_nodes.len() > MAX_SYNC_DELTA_ITEMS
            || delta.spans.len() > MAX_SYNC_DELTA_ITEMS
            || delta.memories.len() > MAX_SYNC_DELTA_ITEMS
            || delta.memory_edges.len() > MAX_SYNC_DELTA_ITEMS
        {
            return Err(DbError::PayloadTooLarge("sync delta item count exceeds safety cap".into()));
        }

        // ── Phase 1: Strictly read-only cryptographic & structural validation (ZERO mutation!) ──
        struct VerifiedSyncChunk {
            hash: [u8; 32],
            raw_len: u32,
            compressed: Vec<u8>,
            raw: Vec<u8>,
        }
        struct ParsedSyncNode {
            hash: [u8; 32],
            parent: Option<[u8; 32]>,
            content_blob: [u8; 32],
            src_idx: usize,
        }

        let mut verified_chunks: Vec<VerifiedSyncChunk> = Vec::with_capacity(delta.chunks.len());
        let mut chunk_idx: HashMap<[u8; 32], usize> = HashMap::with_capacity(delta.chunks.len());
        for ch in &delta.chunks {
            let expected = parse_hash32(&ch.hash)?;
            if ch.raw_len > MAX_STORED_CHUNK_RAW_BYTES {
                return Err(DbError::PayloadTooLarge("sync chunk raw_len exceeds cap".into()));
            }
            let raw = lz4::decompress_bounded(&ch.lz4_bytes, ch.raw_len as usize)?;
            if raw.len() != ch.raw_len as usize {
                return Err(DbError::Corruption("sync chunk decompressed length mismatch".into()));
            }
            if blake3::hash(&raw) != expected {
                return Err(DbError::Corruption("sync chunk BLAKE3 hash mismatch".into()));
            }
            let idx = verified_chunks.len();
            verified_chunks.push(VerifiedSyncChunk {
                hash: expected,
                raw_len: ch.raw_len,
                compressed: ch.lz4_bytes.clone(),
                raw,
            });
            chunk_idx.entry(expected).or_insert(idx);
        }

        let empty_blob_hash = blake3::hash(b"");
        let mut parsed_blobs: Vec<([u8; 32], u64, Vec<[u8; 32]>)> =
            Vec::with_capacity(delta.blobs.len());
        let mut blob_idx: HashMap<[u8; 32], usize> = HashMap::with_capacity(delta.blobs.len());
        for b in &delta.blobs {
            let bh = parse_hash32(&b.hash)?;
            if b.raw_len > MAX_EDGE_SNAPSHOT_BYTES as u64 {
                return Err(DbError::PayloadTooLarge("sync blob exceeds snapshot cap".into()));
            }
            if b.chunk_hashes.len() > MAX_SYNC_DELTA_ITEMS {
                return Err(DbError::PayloadTooLarge("sync blob chunk count exceeds cap".into()));
            }
            let mut chs = Vec::with_capacity(b.chunk_hashes.len());
            let mut hasher = Blake3Hasher::new();
            let mut sum_len = 0u64;
            for ch_hex in &b.chunk_hashes {
                let ch = parse_hash32(ch_hex)?;
                if let Some(&ci) = chunk_idx.get(&ch) {
                    let raw = &verified_chunks[ci].raw;
                    sum_len = sum_len
                        .checked_add(raw.len() as u64)
                        .ok_or_else(|| DbError::PayloadTooLarge("sync blob length overflow".into()))?;
                    hasher.update(raw);
                } else if let Some(stored) = self.chunks.chunks.get(&ch) {
                    let dec = lz4::decompress_bounded(&stored.compressed, stored.raw_len as usize)?;
                    if dec.len() != stored.raw_len as usize {
                        return Err(DbError::Corruption("stored chunk length mismatch".into()));
                    }
                    sum_len = sum_len
                        .checked_add(dec.len() as u64)
                        .ok_or_else(|| DbError::PayloadTooLarge("sync blob length overflow".into()))?;
                    hasher.update(&dec);
                } else {
                    return Err(DbError::Corruption("sync blob missing chunk".into()));
                }
                chs.push(ch);
            }
            if sum_len != b.raw_len {
                return Err(DbError::Corruption("sync blob declared length mismatch".into()));
            }
            if hasher.finalize() != bh {
                return Err(DbError::Corruption("sync blob BLAKE3 hash mismatch".into()));
            }
            let idx = parsed_blobs.len();
            parsed_blobs.push((bh, b.raw_len, chs));
            blob_idx.entry(bh).or_insert(idx);
        }

        let blob_available = |bh: &[u8; 32]| -> bool {
            self.chunks.blobs.contains_key(bh)
                || blob_idx.contains_key(bh)
                || chunk_idx.contains_key(bh)
                || self.chunks.chunks.contains_key(bh)
                || *bh == empty_blob_hash
        };

        let read_blob_phase1 = |bh: &[u8; 32]| -> Result<Vec<u8>> {
            if self.chunks.blobs.contains_key(bh) {
                return self.chunks.get(bh);
            }
            if let Some(&bi) = blob_idx.get(bh) {
                let (_, raw_len, ref chs) = parsed_blobs[bi];
                let mut out = Vec::with_capacity((raw_len as usize).min(64 * 1024));
                for ch in chs {
                    if let Some(&ci) = chunk_idx.get(ch) {
                        out.extend_from_slice(&verified_chunks[ci].raw);
                    } else if let Some(stored) = self.chunks.chunks.get(ch) {
                        out.extend_from_slice(&lz4::decompress_bounded(
                            &stored.compressed,
                            stored.raw_len as usize,
                        )?);
                    } else {
                        return Err(DbError::Corruption("sync blob missing chunk".into()));
                    }
                }
                return Ok(out);
            }
            if let Some(&ci) = chunk_idx.get(bh) {
                return Ok(verified_chunks[ci].raw.clone());
            }
            if let Some(stored) = self.chunks.chunks.get(bh) {
                return lz4::decompress_bounded(&stored.compressed, stored.raw_len as usize);
            }
            if *bh == empty_blob_hash {
                return Ok(Vec::new());
            }
            Err(DbError::Corruption("sync delta references missing blob".into()))
        };

        // Pre-parse Merkle nodes & validate parent existence, acyclicity, and exact BLAKE3 node hash
        let mut parsed_nodes: Vec<ParsedSyncNode> = Vec::with_capacity(delta.merkle_nodes.len());
        let mut node_idx: HashMap<[u8; 32], usize> =
            HashMap::with_capacity(delta.merkle_nodes.len());
        for (src_idx, n) in delta.merkle_nodes.iter().enumerate() {
            let nh = parse_hash32(&n.hash)?;
            let parent = match &n.parent {
                Some(p) if !p.is_empty() => Some(parse_hash32(p)?),
                _ => None,
            };
            let content_blob = parse_hash32(&n.content_blob)?;
            if let Some(&prev_i) = node_idx.get(&nh) {
                if parsed_nodes[prev_i].parent != parent
                    || parsed_nodes[prev_i].content_blob != content_blob
                {
                    return Err(DbError::Corruption("conflicting duplicate sync Merkle node".into()));
                }
                continue;
            }
            let idx = parsed_nodes.len();
            parsed_nodes.push(ParsedSyncNode {
                hash: nh,
                parent,
                content_blob,
                src_idx,
            });
            node_idx.insert(nh, idx);
        }

        let mut verified_acyclic: HashSet<[u8; 32]> = HashSet::with_capacity(parsed_nodes.len());
        let mut visiting: HashSet<[u8; 32]> = HashSet::new();
        for pn in &parsed_nodes {
            if verified_acyclic.contains(&pn.hash) {
                continue;
            }
            visiting.clear();
            let mut curr = Some(pn.hash);
            let mut steps = 0usize;
            while let Some(h) = curr {
                if verified_acyclic.contains(&h) {
                    break;
                }
                if !visiting.insert(h) {
                    return Err(DbError::Corruption("sync Merkle node cycle detected".into()));
                }
                steps += 1;
                if steps > 100_000 {
                    return Err(DbError::Corruption("sync Merkle-DAG depth limit exceeded".into()));
                }
                if let Some(&ni) = node_idx.get(&h) {
                    curr = parsed_nodes[ni].parent;
                } else if let Some(existing) = self.merkle_nodes.get(&h) {
                    curr = existing.parent;
                } else {
                    return Err(DbError::Corruption("sync Merkle node missing parent".into()));
                }
            }
            verified_acyclic.extend(visiting.drain());
        }

        for pn in &parsed_nodes {
            let n = &delta.merkle_nodes[pn.src_idx];
            let content_bytes = read_blob_phase1(&pn.content_blob)?;
            if std::str::from_utf8(&content_bytes).is_err() {
                return Err(DbError::Corruption("sync Merkle node content is not UTF-8".into()));
            }
            if compute_merkle_node_hash(pn.parent, &n.role, &content_bytes) != pn.hash {
                return Err(DbError::Corruption("sync Merkle node BLAKE3 hash mismatch".into()));
            }
        }

        // Pre-validate all spans & deduplicate duplicate `span_id`s both against `self` AND within `delta`
        let opt_blob = |h: &Option<String>| -> Result<Option<[u8; 32]>> {
            match h {
                Some(x) if !x.is_empty() => Ok(Some(parse_hash32(x)?)),
                _ => Ok(None),
            }
        };
        let mut seen_span_ids: HashSet<String> =
            self.spans.iter().map(|s| s.span_id.clone()).collect();
        let mut validated_spans: Vec<(usize, [Option<[u8; 32]>; 6])> =
            Vec::with_capacity(delta.spans.len());
        let mut spans_skipped = 0usize;
        for (src_i, s) in delta.spans.iter().enumerate() {
            if !seen_span_ids.insert(s.span_id.clone()) {
                spans_skipped += 1;
                continue;
            }
            let hashes = [
                opt_blob(&s.tool_args_blob)?,
                opt_blob(&s.tool_result_blob)?,
                opt_blob(&s.error_blob)?,
                opt_blob(&s.output_blob)?,
                opt_blob(&s.attrs_blob)?,
                opt_blob(&s.prompt_head_hash)?,
            ];
            for b in hashes[..5].iter().copied().flatten() {
                if !blob_available(&b) {
                    return Err(DbError::Corruption("sync span references missing blob".into()));
                }
            }
            validated_spans.push((src_i, hashes));
        }

        // Pre-validate all memories (hashes, blob existence, finite importance, finite embeddings)
        let mut validated_memories: Vec<(usize, Option<[u8; 32]>)> =
            Vec::with_capacity(delta.memories.len());
        for (src_i, m) in delta.memories.iter().enumerate() {
            if m.id.is_empty() {
                return Err(DbError::InvalidArgument("memory id must not be empty".into()));
            }
            if !m.importance.is_finite() {
                return Err(DbError::InvalidArgument("importance must be finite".into()));
            }
            let content_blob = if m.content_override.is_some() {
                None
            } else {
                let bh = parse_hash32(&m.content_blob)?;
                if !blob_available(&bh) {
                    return Err(DbError::Corruption("sync memory references missing blob".into()));
                }
                Some(bh)
            };
            if let Some(ref emb) = m.embedding {
                validate_vector(emb)?;
            }
            validated_memories.push((src_i, content_blob));
        }

        // ── Phase 2: All checks passed — idempotently commit to `self` ──
        drop(chunk_idx);
        drop(blob_idx);
        drop(node_idx);
        drop(verified_acyclic);
        drop(visiting);
        drop(seen_span_ids);

        let mut res = EdgeSyncApplyResult {
            spans_skipped,
            ..Default::default()
        };
        for vc in verified_chunks {
            if self.chunks.chunks.contains_key(&vc.hash) {
                res.chunks_deduped += 1;
            } else {
                self.chunks.stored_bytes += vc.compressed.len() as u64;
                self.chunks.logical_bytes += vc.raw_len as u64;
                self.chunks.total_chunk_refs += 1;
                self.chunks.chunks.insert(
                    vc.hash,
                    StoredChunk {
                        raw_len: vc.raw_len,
                        compressed: vc.compressed,
                        ref_count: 1,
                    },
                );
                res.chunks_inserted += 1;
            }
        }

        for (bh, raw_len, chs) in parsed_blobs {
            if self.chunks.blobs.contains_key(&bh) {
                continue;
            }
            self.chunks.blobs.insert(
                bh,
                BlobRecipe {
                    raw_len,
                    chunk_hashes: chs,
                    ref_count: 1,
                },
            );
        }

        for pn in parsed_nodes {
            if self.merkle_nodes.contains_key(&pn.hash) {
                continue;
            }
            let n = &delta.merkle_nodes[pn.src_idx];
            self.ensure_blob_recipe_present(pn.content_blob)?;
            let role_id = self.strings.intern(&n.role);
            self.merkle_nodes.insert(
                pn.hash,
                MerkleNode {
                    parent: pn.parent,
                    depth: n.depth,
                    role_id,
                    content_blob: pn.content_blob,
                    raw_len: n.raw_len,
                    token_est: n.token_est,
                    ref_count: 1,
                },
            );
            res.merkle_nodes_inserted += 1;
        }

        let mut inserted_spans_for_wal: Vec<Vec<u8>> = Vec::new();
        for (src_i, hashes) in validated_spans {
            let s = &delta.spans[src_i];
            let [
                tool_args_blob,
                tool_result_blob,
                error_blob,
                output_blob,
                attrs_blob,
                prompt_head_hash,
            ] = hashes;
            for b in hashes[..5].iter().copied().flatten() {
                self.ensure_blob_recipe_present(b)?;
            }

            let trace_id_str = self.strings.intern(&s.trace_id);
            let name_id = self.strings.intern(&s.name);
            let kind_id = self.strings.intern(&s.kind);
            let model_id = s.model.as_deref().map(|m| self.strings.intern(m));
            let tool_name_id = s.tool_name.as_deref().map(|t| self.strings.intern(t));
            let status_id = self.strings.intern(&s.status);

            let mut search_buf = s.name.clone();
            if let Some(ref tn) = s.tool_name {
                search_buf.push(' ');
                search_buf.push_str(tn);
            }
            if let Some(ob) = output_blob
                && let Ok(txt) = self.chunks.get_string(&ob)
            {
                search_buf.push(' ');
                search_buf.push_str(&txt);
            }
            if let Some(trb) = tool_result_blob
                && let Ok(txt) = self.chunks.get_string(&trb)
            {
                search_buf.push(' ');
                search_buf.push_str(&txt);
            }
            if let Some(hh) = prompt_head_hash
                && let Some(node) = self.merkle_nodes.get(&hh)
                && let Ok(txt) = self.chunks.get_string(&node.content_blob)
            {
                search_buf.push(' ');
                search_buf.push_str(&txt);
            }
            self.bm25.index_doc(
                format!("span:{}", s.span_id),
                s.span_id.clone(),
                "span",
                "spans".to_string(),
                &search_buf,
            );

            if self.wal_enabled && !self.wal_replaying {
                let messages = prompt_head_hash
                    .and_then(|hh| self.reconstruct_conversation(&hex_encode(&hh)).ok());
                let meta = EdgeSpanMeta {
                    span_id: Some(s.span_id.clone()),
                    parent_span_id: s.parent_span_id.clone(),
                    name: Some(s.name.clone()),
                    kind: Some(s.kind.clone()),
                    model: s.model.clone(),
                    tool_name: s.tool_name.clone(),
                    tool_args: tool_args_blob.and_then(|b| self.chunks.get_string(&b).ok()),
                    tool_result: tool_result_blob.and_then(|b| self.chunks.get_string(&b).ok()),
                    status: Some(s.status.clone()),
                    error_message: error_blob.and_then(|b| self.chunks.get_string(&b).ok()),
                    timestamp_ms: s.timestamp_ms,
                    latency_ms: s.latency_ms,
                    input_tokens: s.input_tokens,
                    output_tokens: s.output_tokens,
                    cost_usd: s.cost_usd,
                    output_text: output_blob.and_then(|b| self.chunks.get_string(&b).ok()),
                    attrs: self.resolve_attrs(attrs_blob),
                };
                let tail = messages.as_deref().map(|m| (None, m));
                inserted_spans_for_wal.push(encode_wal_span_payload(
                    &s.span_id,
                    &s.trace_id,
                    s.timestamp_ms,
                    &meta,
                    tail,
                    prompt_head_hash,
                ));
            }

            let idx = self.spans.len();
            self.spans.push(InternalSpan {
                span_id: s.span_id.clone(),
                trace_id_str,
                parent_span_id: s.parent_span_id.clone(),
                name_id,
                kind_id,
                model_id,
                tool_name_id,
                tool_args_blob,
                tool_result_blob,
                status_id,
                error_blob,
                timestamp_ms: s.timestamp_ms,
                latency_ms: s.latency_ms,
                input_tokens: s.input_tokens,
                output_tokens: s.output_tokens,
                cost_usd: s.cost_usd,
                prompt_head_hash,
                output_blob,
                attrs_blob,
            });
            self.trace_spans.entry(s.trace_id.clone()).or_default().push(idx);
            res.spans_inserted += 1;
        }

        // LWW conflict resolution for memories (`ingested_at_ms` / `valid_until_ms`)
        for (src_i, parsed_bh) in validated_memories {
            let m = &delta.memories[src_i];
            let content_blob = if let Some(ref txt) = m.content_override {
                self.chunks.put(txt.as_bytes()).0
            } else {
                let bh = parsed_bh.unwrap();
                self.ensure_blob_recipe_present(bh)?;
                bh
            };
            let should_apply = if let Some(existing) = self.memories.get(&m.id) {
                if m.ingested_at_ms > existing.ingested_at_ms {
                    true
                } else if m.ingested_at_ms == existing.ingested_at_ms {
                    match (existing.valid_until_ms, m.valid_until_ms) {
                        (None, Some(_)) => true,
                        (Some(old_u), Some(new_u)) if new_u > old_u => true,
                        _ => false,
                    }
                } else {
                    false
                }
            } else {
                true
            };
            if !should_apply {
                continue;
            }
            let was_existing = self.memories.contains_key(&m.id);
            let vec_hash = m
                .embedding
                .as_deref()
                .map(|emb| self.vector_pool.intern(emb, self.store_exact_f32));
            let user_id_str = self.strings.intern(&m.user_id);
            let content_str = self.chunks.get_string(&content_blob).unwrap_or_default();
            self.bm25.index_doc(
                format!("mem:{}", m.id),
                m.id.clone(),
                "memory",
                format!("mem:{}", m.user_id),
                &content_str,
            );
            self.memories.insert(
                m.id.clone(),
                InternalMemory {
                    id: m.id.clone(),
                    user_id_str,
                    content_blob,
                    vec_hash,
                    valid_from_ms: m.valid_from_ms,
                    valid_until_ms: m.valid_until_ms,
                    ingested_at_ms: m.ingested_at_ms,
                    importance: m.importance.clamp(0.0, 1.0),
                },
            );
            if self.wal_enabled && !self.wal_replaying {
                let mut p = Vec::with_capacity(64 + content_str.len());
                write_str(&mut p, &m.id);
                write_str(&mut p, &m.user_id);
                write_str(&mut p, &content_str);
                if let Some(ref emb) = m.embedding {
                    p.push(1u8);
                    write_f32_slice(&mut p, emb);
                } else {
                    p.push(0u8);
                }
                varint::encode_u64(m.valid_from_ms, &mut p);
                varint::encode_u64(m.ingested_at_ms, &mut p);
                p.extend_from_slice(&m.importance.clamp(0.0, 1.0).to_le_bytes());
                self.append_wal_frame(WAL_OP_REMEMBER, &p)?;
                if let Some(vu) = m.valid_until_ms {
                    let mut pi = Vec::with_capacity(16 + m.id.len());
                    write_str(&mut pi, &m.id);
                    varint::encode_u64(vu, &mut pi);
                    self.append_wal_frame(WAL_OP_INVALIDATE_MEMORY, &pi)?;
                }
            }
            if was_existing {
                res.memories_updated += 1;
            } else {
                res.memories_inserted += 1;
            }
        }

        for e in &delta.memory_edges {
            if self.add_memory_edge_checked(&e.from_id, &e.relation, &e.to_id)? {
                res.edges_inserted += 1;
            }
        }

        // Persist synced spans to WAL when WAL mode is active
        for p in inserted_spans_for_wal {
            self.append_wal_frame(WAL_OP_INGEST_SPAN, &p)?;
        }

        self.next_seq = self.next_seq.max(delta.sync_seq);
        Ok(res)
    }
}

#[inline(never)]
fn compute_merkle_node_hash(parent: Option<[u8; 32]>, role: &str, content: &[u8]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"TEDG-NODE\0");
    if let Some(p) = parent {
        h.update(&[1u8]);
        h.update(&p);
    } else {
        h.update(&[0u8]);
    }
    h.update(&(role.len() as u32).to_le_bytes());
    h.update(role.as_bytes());
    h.update(&(content.len() as u32).to_le_bytes());
    h.update(content);
    h.finalize()
}

// ── WAL & Sync JSON / Binary Serialization Helpers ───────────────────────────────────────────────

#[cfg(not(target_arch = "wasm32"))]
fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(DbError::InvalidArgument("WAL path must be a regular file".into()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(DbError::PayloadTooLarge("WAL file exceeds safety cap".into()));
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(DbError::PayloadTooLarge("WAL file exceeded safety cap during read".into()));
    }
    Ok(bytes)
}

fn write_f32_slice(out: &mut Vec<u8>, vals: &[f32]) {
    varint::encode_u64(vals.len() as u64, out);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn read_f32_slice(data: &[u8], pos: &mut usize) -> Result<Vec<f32>> {
    let len = read_count(data, pos)?;
    let bytes_needed = len
        .checked_mul(4)
        .ok_or_else(|| DbError::Corruption("f32 slice length overflow".into()))?;
    if bytes_needed > MAX_EDGE_WAL_FRAME_BYTES || pos.checked_add(bytes_needed).is_none_or(|e| e > data.len()) {
        return Err(DbError::Corruption("unexpected EOF reading f32 slice".into()));
    }
    let mut out = Vec::with_capacity(len.min(MAX_INITIAL_CAPACITY));
    for _ in 0..len {
        out.push(read_f32(data, pos)?);
    }
    Ok(out)
}

fn encode_span_meta_wal(out: &mut Vec<u8>, meta: &EdgeSpanMeta) {
    write_opt_str(out, meta.parent_span_id.as_deref());
    write_opt_str(out, meta.name.as_deref());
    write_opt_str(out, meta.kind.as_deref());
    write_opt_str(out, meta.model.as_deref());
    write_opt_str(out, meta.tool_name.as_deref());
    write_opt_str(out, meta.tool_args.as_deref());
    write_opt_str(out, meta.tool_result.as_deref());
    write_opt_str(out, meta.status.as_deref());
    write_opt_str(out, meta.error_message.as_deref());
    out.extend_from_slice(&meta.latency_ms.to_le_bytes());
    varint::encode_u64(meta.input_tokens, out);
    varint::encode_u64(meta.output_tokens, out);
    out.extend_from_slice(&meta.cost_usd.to_le_bytes());
    write_opt_str(out, meta.output_text.as_deref());
    if meta.attrs.is_empty() {
        out.push(0u8);
    } else {
        out.push(1u8);
        write_str(out, &JsonValue::Object(meta.attrs.clone()).to_canonical_string());
    }
}

fn decode_span_meta_wal(data: &[u8], pos: &mut usize) -> Result<EdgeSpanMeta> {
    let parent_span_id = read_opt_str(data, pos)?;
    let name = read_opt_str(data, pos)?;
    let kind = read_opt_str(data, pos)?;
    let model = read_opt_str(data, pos)?;
    let tool_name = read_opt_str(data, pos)?;
    let tool_args = read_opt_str(data, pos)?;
    let tool_result = read_opt_str(data, pos)?;
    let status = read_opt_str(data, pos)?;
    let error_message = read_opt_str(data, pos)?;
    let latency_ms = read_f64(data, pos)?;
    let input_tokens = varint::decode_u64(data, pos)?;
    let output_tokens = varint::decode_u64(data, pos)?;
    let cost_usd = read_f64(data, pos)?;
    let output_text = read_opt_str(data, pos)?;
    let attrs = if read_u8(data, pos)? != 0 {
        let s = read_str(data, pos)?;
        match json::parse(&s)? {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        }
    } else {
        BTreeMap::new()
    };
    Ok(EdgeSpanMeta {
        span_id: None,
        parent_span_id,
        name,
        kind,
        model,
        tool_name,
        tool_args,
        tool_result,
        status,
        error_message,
        timestamp_ms: 0,
        latency_ms,
        input_tokens,
        output_tokens,
        cost_usd,
        output_text,
        attrs,
    })
}

#[inline(never)]
fn encode_wal_span_payload(
    span_id: &str,
    trace_id: &str,
    ts: u64,
    meta: &EdgeSpanMeta,
    msg_tail: WalMessageTail<'_>,
    prompt_head_hash: Option<[u8; 32]>,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(256);
    write_str(&mut p, span_id);
    write_str(&mut p, trace_id);
    varint::encode_u64(ts, &mut p);
    encode_span_meta_wal(&mut p, meta);
    if let Some((prefix_head, tail)) = msg_tail {
        p.push(1u8);
        write_opt_hash(&mut p, prefix_head);
        varint::encode_u64(tail.len() as u64, &mut p);
        for (r, c) in tail {
            write_str(&mut p, r);
            write_str(&mut p, c);
        }
    } else {
        p.push(0u8);
        write_opt_hash(&mut p, prompt_head_hash);
    }
    p
}

#[inline(never)]
fn j_str(m: &mut BTreeMap<String, JsonValue>, k: &str, v: &str) {
    m.insert(k.to_string(), JsonValue::String(v.to_string()));
}

#[inline(never)]
fn j_opt_str(m: &mut BTreeMap<String, JsonValue>, k: &str, v: &Option<String>) {
    if let Some(s) = v {
        m.insert(k.to_string(), JsonValue::String(s.clone()));
    }
}

#[inline(never)]
fn j_int(m: &mut BTreeMap<String, JsonValue>, k: &str, v: i64) {
    m.insert(k.to_string(), JsonValue::Int(v));
}

#[inline(never)]
fn j_f64(m: &mut BTreeMap<String, JsonValue>, k: &str, v: f64) {
    m.insert(k.to_string(), JsonValue::Float(v));
}

#[inline(never)]
fn j_bool(m: &mut BTreeMap<String, JsonValue>, k: &str, v: bool) {
    m.insert(k.to_string(), JsonValue::Bool(v));
}

#[inline(never)]
fn j_str_arr(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().cloned().map(JsonValue::String).collect())
}

#[inline(never)]
fn j_opt_s(v: &JsonValue, k: &str) -> Option<String> {
    v.get(k).and_then(JsonValue::as_str).map(String::from)
}

#[inline(never)]
fn j_req_s(v: &JsonValue, k: &str) -> Result<String> {
    j_opt_s(v, k).ok_or_else(|| DbError::InvalidArgument(format!("missing '{k}'")))
}

#[inline(never)]
fn j_u64(v: &JsonValue, k: &str) -> u64 {
    v.get(k).and_then(JsonValue::as_u64).unwrap_or(0)
}

impl EdgeWalStats {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_bool(&mut m, "enabled", self.enabled);
        j_bool(&mut m, "persistent_file", self.persistent_file);
        j_bool(&mut m, "sync_on_append", self.sync_on_append);
        j_int(&mut m, "wal_seq", self.wal_seq as i64);
        j_int(&mut m, "frames_since_checkpoint", self.frames_since_checkpoint as i64);
        j_int(&mut m, "bytes_since_checkpoint", self.bytes_since_checkpoint as i64);
        j_int(&mut m, "checkpoint_threshold_bytes", self.checkpoint_threshold_bytes as i64);
        j_bool(&mut m, "needs_checkpoint", self.needs_checkpoint);
        j_int(&mut m, "total_checkpoints", self.total_checkpoints as i64);
        j_int(&mut m, "recovered_frames", self.recovered_frames as i64);
        j_int(&mut m, "truncated_tail_bytes", self.truncated_tail_bytes as i64);
        j_opt_str(&mut m, "last_error", &self.last_error);
        JsonValue::Object(m)
    }
}

impl EdgeWalReplayReport {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_int(&mut m, "frames_replayed", self.frames_replayed as i64);
        j_int(&mut m, "valid_bytes", self.valid_bytes as i64);
        j_int(&mut m, "truncated_tail_bytes", self.truncated_tail_bytes as i64);
        j_int(&mut m, "last_seq", self.last_seq as i64);
        JsonValue::Object(m)
    }
}

impl EdgeCheckpointReport {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_bool(&mut m, "ok", true);
        j_int(&mut m, "snapshot_bytes", self.snapshot_bytes as i64);
        j_int(&mut m, "wal_bytes_cleared", self.wal_bytes_cleared as i64);
        j_int(&mut m, "wal_frames_cleared", self.wal_frames_cleared as i64);
        j_int(&mut m, "total_checkpoints", self.total_checkpoints as i64);
        JsonValue::Object(m)
    }
}

impl EdgeSyncManifest {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("chunk_hashes".into(), j_str_arr(&self.chunk_hashes));
        m.insert("merkle_heads".into(), j_str_arr(&self.merkle_heads));
        m.insert("span_ids".into(), j_str_arr(&self.span_ids));
        m.insert("memory_ids".into(), j_str_arr(&self.memory_ids));
        j_int(&mut m, "sync_seq", self.sync_seq as i64);
        JsonValue::Object(m)
    }
}

impl EdgeSyncDelta {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_int(&mut m, "sync_seq", self.sync_seq as i64);
        j_int(&mut m, "from_span_count", self.from_span_count as i64);
        m.insert(
            "chunks".into(),
            JsonValue::Array(
                self.chunks
                    .iter()
                    .map(|c| {
                        let mut o = BTreeMap::new();
                        j_str(&mut o, "hash", &c.hash);
                        j_int(&mut o, "raw_len", c.raw_len as i64);
                        j_str(&mut o, "lz4_b64", &base64_encode(&c.lz4_bytes));
                        JsonValue::Object(o)
                    })
                    .collect(),
            ),
        );
        m.insert(
            "blobs".into(),
            JsonValue::Array(
                self.blobs
                    .iter()
                    .map(|b| {
                        let mut o = BTreeMap::new();
                        j_str(&mut o, "hash", &b.hash);
                        j_int(&mut o, "raw_len", b.raw_len as i64);
                        o.insert("chunk_hashes".into(), j_str_arr(&b.chunk_hashes));
                        JsonValue::Object(o)
                    })
                    .collect(),
            ),
        );
        m.insert(
            "merkle_nodes".into(),
            JsonValue::Array(
                self.merkle_nodes
                    .iter()
                    .map(|n| {
                        let mut o = BTreeMap::new();
                        j_str(&mut o, "hash", &n.hash);
                        j_opt_str(&mut o, "parent", &n.parent);
                        j_int(&mut o, "depth", n.depth as i64);
                        j_str(&mut o, "role", &n.role);
                        j_str(&mut o, "content_blob", &n.content_blob);
                        j_int(&mut o, "raw_len", n.raw_len as i64);
                        j_int(&mut o, "token_est", n.token_est as i64);
                        JsonValue::Object(o)
                    })
                    .collect(),
            ),
        );
        m.insert(
            "spans".into(),
            JsonValue::Array(
                self.spans
                    .iter()
                    .map(|s| {
                        let mut o = BTreeMap::new();
                        j_str(&mut o, "span_id", &s.span_id);
                        j_str(&mut o, "trace_id", &s.trace_id);
                        j_opt_str(&mut o, "parent_span_id", &s.parent_span_id);
                        j_str(&mut o, "name", &s.name);
                        j_str(&mut o, "kind", &s.kind);
                        j_opt_str(&mut o, "model", &s.model);
                        j_opt_str(&mut o, "tool_name", &s.tool_name);
                        j_opt_str(&mut o, "tool_args_blob", &s.tool_args_blob);
                        j_opt_str(&mut o, "tool_result_blob", &s.tool_result_blob);
                        j_str(&mut o, "status", &s.status);
                        j_opt_str(&mut o, "error_blob", &s.error_blob);
                        j_int(&mut o, "timestamp_ms", s.timestamp_ms as i64);
                        j_f64(&mut o, "latency_ms", s.latency_ms);
                        j_int(&mut o, "input_tokens", s.input_tokens as i64);
                        j_int(&mut o, "output_tokens", s.output_tokens as i64);
                        j_f64(&mut o, "cost_usd", s.cost_usd);
                        j_opt_str(&mut o, "prompt_head_hash", &s.prompt_head_hash);
                        j_opt_str(&mut o, "output_blob", &s.output_blob);
                        j_opt_str(&mut o, "attrs_blob", &s.attrs_blob);
                        JsonValue::Object(o)
                    })
                    .collect(),
            ),
        );
        m.insert(
            "memories".into(),
            JsonValue::Array(
                self.memories
                    .iter()
                    .map(|mem| {
                        let mut o = BTreeMap::new();
                        j_str(&mut o, "id", &mem.id);
                        j_str(&mut o, "user_id", &mem.user_id);
                        j_str(&mut o, "content_blob", &mem.content_blob);
                        j_opt_str(&mut o, "content", &mem.content_override);
                        if let Some(ref emb) = mem.embedding {
                            o.insert(
                                "embedding".into(),
                                JsonValue::Array(
                                    emb.iter().map(|&v| JsonValue::Float(v as f64)).collect(),
                                ),
                            );
                        }
                        j_int(&mut o, "valid_from_ms", mem.valid_from_ms as i64);
                        if let Some(vu) = mem.valid_until_ms {
                            j_int(&mut o, "valid_until_ms", vu as i64);
                        }
                        j_int(&mut o, "ingested_at_ms", mem.ingested_at_ms as i64);
                        j_f64(&mut o, "importance", mem.importance as f64);
                        JsonValue::Object(o)
                    })
                    .collect(),
            ),
        );
        m.insert(
            "memory_edges".into(),
            JsonValue::Array(
                self.memory_edges
                    .iter()
                    .map(|e| {
                        let mut o = BTreeMap::new();
                        j_str(&mut o, "from_id", &e.from_id);
                        j_str(&mut o, "relation", &e.relation);
                        j_str(&mut o, "to_id", &e.to_id);
                        JsonValue::Object(o)
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }

    #[inline(never)]
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        if val.as_object().is_none() {
            return Err(DbError::InvalidArgument("sync delta must be a JSON object".into()));
        }
        let sync_seq = j_u64(val, "sync_seq");
        let from_span_count = j_u64(val, "from_span_count") as usize;

        let mut chunks = Vec::new();
        if let Some(arr) = j_bounded_arr(val, "chunks")? {
            for item in arr {
                let hash = j_req_s(item, "hash")?;
                let (raw_len, lz4_bytes) = if let Some(b64) = j_opt_s(item, "lz4_b64") {
                    let rl_u64 = item
                        .get("raw_len")
                        .and_then(JsonValue::as_u64)
                        .ok_or_else(|| DbError::InvalidArgument("missing 'raw_len'".into()))?;
                    let raw_len = u32::try_from(rl_u64)
                        .map_err(|_| DbError::PayloadTooLarge("chunk raw_len exceeds u32".into()))?;
                    if raw_len > MAX_STORED_CHUNK_RAW_BYTES {
                        return Err(DbError::PayloadTooLarge("chunk raw_len exceeds cap".into()));
                    }
                    if b64.len() > (MAX_STORED_CHUNK_RAW_BYTES as usize) * 2 {
                        return Err(DbError::PayloadTooLarge("chunk lz4_b64 exceeds cap".into()));
                    }
                    (raw_len, base64_decode(&b64)?)
                } else if let Some(b64) = j_opt_s(item, "data_b64") {
                    if b64.len() > ((MAX_STORED_CHUNK_RAW_BYTES as usize) * 4) / 3 + 64 {
                        return Err(DbError::PayloadTooLarge("chunk data_b64 exceeds cap".into()));
                    }
                    let raw = base64_decode(&b64)?;
                    let raw_len = u32::try_from(raw.len())
                        .map_err(|_| DbError::PayloadTooLarge("chunk raw_len exceeds u32".into()))?;
                    if raw_len > MAX_STORED_CHUNK_RAW_BYTES {
                        return Err(DbError::PayloadTooLarge("chunk raw_len exceeds cap".into()));
                    }
                    (raw_len, lz4::compress(&raw))
                } else {
                    return Err(DbError::InvalidArgument("missing chunk payload".into()));
                };
                chunks.push(EdgeSyncChunk { hash, raw_len, lz4_bytes });
            }
        }

        let mut blobs = Vec::new();
        if let Some(arr) = j_bounded_arr(val, "blobs")? {
            for item in arr {
                let hash = j_req_s(item, "hash")?;
                let raw_len = j_u64(item, "raw_len");
                if raw_len > MAX_EDGE_SNAPSHOT_BYTES as u64 {
                    return Err(DbError::PayloadTooLarge("sync blob exceeds snapshot cap".into()));
                }
                let mut chunk_hashes = Vec::new();
                if let Some(a) = j_bounded_arr(item, "chunk_hashes")? {
                    chunk_hashes.reserve(a.len().min(MAX_INITIAL_CAPACITY));
                    for x in a {
                        let s = x.as_str().ok_or_else(|| {
                            DbError::InvalidArgument("chunk_hashes entries must be strings".into())
                        })?;
                        chunk_hashes.push(s.to_string());
                    }
                }
                blobs.push(EdgeSyncBlob { hash, raw_len, chunk_hashes });
            }
        }

        let mut merkle_nodes = Vec::new();
        if let Some(arr) = j_bounded_arr(val, "merkle_nodes")? {
            for item in arr {
                let depth = u32::try_from(j_u64(item, "depth").max(1))
                    .map_err(|_| DbError::InvalidArgument("merkle node depth exceeds u32".into()))?;
                let raw_len = u32::try_from(j_u64(item, "raw_len"))
                    .map_err(|_| DbError::PayloadTooLarge("merkle node raw_len exceeds u32".into()))?;
                let token_est = u32::try_from(j_u64(item, "token_est"))
                    .map_err(|_| DbError::InvalidArgument("merkle node token_est exceeds u32".into()))?;
                merkle_nodes.push(EdgeSyncMerkleNode {
                    hash: j_req_s(item, "hash")?,
                    parent: j_opt_s(item, "parent"),
                    depth,
                    role: j_opt_s(item, "role").unwrap_or_else(|| "user".into()),
                    content_blob: j_req_s(item, "content_blob")?,
                    raw_len,
                    token_est,
                });
            }
        }

        let mut spans = Vec::new();
        if let Some(arr) = j_bounded_arr(val, "spans")? {
            for item in arr {
                spans.push(EdgeSyncSpan {
                    span_id: j_req_s(item, "span_id")?,
                    trace_id: j_opt_s(item, "trace_id").unwrap_or_default(),
                    parent_span_id: j_opt_s(item, "parent_span_id"),
                    name: j_opt_s(item, "name").unwrap_or_else(|| "span".into()),
                    kind: j_opt_s(item, "kind").unwrap_or_else(|| "llm".into()),
                    model: j_opt_s(item, "model"),
                    tool_name: j_opt_s(item, "tool_name"),
                    tool_args_blob: j_opt_s(item, "tool_args_blob"),
                    tool_result_blob: j_opt_s(item, "tool_result_blob"),
                    status: j_opt_s(item, "status").unwrap_or_else(|| "ok".into()),
                    error_blob: j_opt_s(item, "error_blob"),
                    timestamp_ms: j_u64(item, "timestamp_ms"),
                    latency_ms: item.get("latency_ms").and_then(JsonValue::as_f64).unwrap_or(0.0),
                    input_tokens: j_u64(item, "input_tokens"),
                    output_tokens: j_u64(item, "output_tokens"),
                    cost_usd: item.get("cost_usd").and_then(JsonValue::as_f64).unwrap_or(0.0),
                    prompt_head_hash: j_opt_s(item, "prompt_head_hash"),
                    output_blob: j_opt_s(item, "output_blob"),
                    attrs_blob: j_opt_s(item, "attrs_blob"),
                });
            }
        }

        let mut memories = Vec::new();
        if let Some(arr) = j_bounded_arr(val, "memories")? {
            for item in arr {
                let embedding = if let Some(a) = j_bounded_arr(item, "embedding")? {
                    let mut v = Vec::with_capacity(a.len().min(MAX_INITIAL_CAPACITY));
                    for el in a {
                        let f = el.as_f64().ok_or_else(|| {
                            DbError::InvalidArgument("embedding element must be numeric".into())
                        })?;
                        v.push(f as f32);
                    }
                    Some(v)
                } else {
                    None
                };
                memories.push(EdgeSyncMemory {
                    id: j_req_s(item, "id")?,
                    user_id: j_opt_s(item, "user_id").unwrap_or_else(|| "default".into()),
                    content_blob: j_opt_s(item, "content_blob").unwrap_or_default(),
                    content_override: j_opt_s(item, "content"),
                    embedding,
                    valid_from_ms: j_u64(item, "valid_from_ms"),
                    valid_until_ms: item.get("valid_until_ms").and_then(JsonValue::as_u64),
                    ingested_at_ms: j_u64(item, "ingested_at_ms"),
                    importance: item.get("importance").and_then(JsonValue::as_f64).unwrap_or(0.5) as f32,
                });
            }
        }

        let mut memory_edges = Vec::new();
        if let Some(arr) = j_bounded_arr(val, "memory_edges")? {
            for item in arr {
                if let (Some(from_id), Some(relation), Some(to_id)) = (
                    j_opt_s(item, "from_id"),
                    j_opt_s(item, "relation"),
                    j_opt_s(item, "to_id"),
                ) {
                    memory_edges.push(EdgeMemoryEdge { from_id, relation, to_id });
                }
            }
        }

        Ok(Self {
            sync_seq,
            from_span_count,
            chunks,
            blobs,
            merkle_nodes,
            spans,
            memories,
            memory_edges,
        })
    }
}

#[inline(never)]
fn j_bounded_arr<'a>(val: &'a JsonValue, k: &str) -> Result<Option<&'a [JsonValue]>> {
    let Some(arr) = val.get(k).and_then(JsonValue::as_array) else {
        return Ok(None);
    };
    if arr.len() > MAX_SYNC_DELTA_ITEMS {
        return Err(DbError::PayloadTooLarge("sync delta item count exceeds safety cap".into()));
    }
    Ok(Some(arr))
}

impl EdgeSyncApplyResult {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_bool(&mut m, "ok", true);
        j_int(&mut m, "chunks_inserted", self.chunks_inserted as i64);
        j_int(&mut m, "chunks_deduped", self.chunks_deduped as i64);
        j_int(&mut m, "merkle_nodes_inserted", self.merkle_nodes_inserted as i64);
        j_int(&mut m, "spans_inserted", self.spans_inserted as i64);
        j_int(&mut m, "spans_skipped", self.spans_skipped as i64);
        j_int(&mut m, "memories_inserted", self.memories_inserted as i64);
        j_int(&mut m, "memories_updated", self.memories_updated as i64);
        j_int(&mut m, "edges_inserted", self.edges_inserted as i64);
        JsonValue::Object(m)
    }
}

// ── Shared JSON & Validation Helpers ─────────────────────────────────────────────────────────────

pub(crate) fn parse_span_from_json(val: &JsonValue) -> Result<EdgeSpan> {
    let obj = val
        .as_object()
        .ok_or_else(|| DbError::InvalidArgument("span must be a JSON object".into()))?;
    let mut span = EdgeSpan::default();
    if let Some(s) = obj.get("span_id").and_then(JsonValue::as_str) {
        span.span_id = s.to_string();
    }
    if let Some(s) = obj.get("trace_id").and_then(JsonValue::as_str) {
        span.trace_id = s.to_string();
    }
    span.parent_span_id = obj
        .get("parent_span_id")
        .and_then(JsonValue::as_str)
        .map(String::from);
    if let Some(s) = obj.get("name").and_then(JsonValue::as_str) {
        span.name = s.to_string();
    }
    if let Some(s) = obj.get("kind").and_then(JsonValue::as_str) {
        span.kind = s.to_string();
    }
    span.model = obj.get("model").and_then(JsonValue::as_str).map(String::from);
    span.tool_name = obj
        .get("tool_name")
        .and_then(JsonValue::as_str)
        .map(String::from);
    span.tool_args = obj
        .get("tool_args")
        .and_then(JsonValue::as_str)
        .map(String::from);
    span.tool_result = obj
        .get("tool_result")
        .and_then(JsonValue::as_str)
        .map(String::from);
    if let Some(s) = obj.get("status").and_then(JsonValue::as_str) {
        span.status = s.to_string();
    }
    span.error_message = obj
        .get("error_message")
        .and_then(JsonValue::as_str)
        .map(String::from);
    span.timestamp_ms = obj
        .get("timestamp_ms")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    span.latency_ms = obj
        .get("latency_ms")
        .and_then(JsonValue::as_f64)
        .unwrap_or(0.0);
    span.input_tokens = obj
        .get("input_tokens")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    span.output_tokens = obj
        .get("output_tokens")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    span.cost_usd = obj
        .get("cost_usd")
        .and_then(JsonValue::as_f64)
        .unwrap_or(0.0);
    span.output_text = obj
        .get("output_text")
        .and_then(JsonValue::as_str)
        .map(String::from);
    if let Some(arr) = obj.get("messages").and_then(JsonValue::as_array) {
        let mut msgs = Vec::with_capacity(arr.len());
        for item in arr {
            if let Some(mo) = item.as_object() {
                let role = mo
                    .get("role")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("user")
                    .to_string();
                let content = mo
                    .get("content")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                msgs.push((role, content));
            } else if let Some(pair) = item.as_array()
                && pair.len() == 2
            {
                let role = pair[0].as_str().unwrap_or("user").to_string();
                let content = pair[1].as_str().unwrap_or("").to_string();
                msgs.push((role, content));
            }
        }
        if !msgs.is_empty() {
            span.messages = Some(msgs);
        }
    }
    if let Some(attrs) = obj.get("attrs").and_then(JsonValue::as_object) {
        span.attrs = attrs.clone();
    }
    Ok(span)
}

fn validate_vector(vec: &[f32]) -> Result<()> {
    if vec.is_empty() {
        return Err(DbError::InvalidArgument("vector must not be empty".into()));
    }
    if vec.iter().any(|x| !x.is_finite()) {
        return Err(DbError::InvalidArgument(
            "vector contains NaN or infinite values".into(),
        ));
    }
    Ok(())
}

fn parse_hash32(hex: &str) -> Result<[u8; 32]> {
    let raw = hex_decode(hex.trim())?;
    if raw.len() != 32 {
        return Err(DbError::InvalidArgument(format!(
            "expected 64-char hex hash, got {} bytes",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

// ── Binary Codec Primitives ──────────────────────────────────────────────────────────────────────

fn write_str(out: &mut Vec<u8>, s: &str) {
    varint::encode_u64(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn write_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    if let Some(v) = s {
        out.push(1u8);
        write_str(out, v);
    } else {
        out.push(0u8);
    }
}

fn write_bytes(out: &mut Vec<u8>, b: &[u8]) {
    varint::encode_u64(b.len() as u64, out);
    out.extend_from_slice(b);
}

fn write_opt_hash(out: &mut Vec<u8>, h: Option<[u8; 32]>) {
    if let Some(v) = h {
        out.push(1u8);
        out.extend_from_slice(&v);
    } else {
        out.push(0u8);
    }
}

fn write_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    if let Some(x) = v {
        out.push(1u8);
        varint::encode_u64(x as u64, out);
    } else {
        out.push(0u8);
    }
}

fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= data.len() {
        return Err(DbError::Corruption("unexpected EOF reading u8".into()));
    }
    let b = data[*pos];
    *pos += 1;
    Ok(b)
}

fn read_u64_le(data: &[u8], pos: &mut usize) -> Result<u64> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| DbError::Corruption("offset overflow reading u64".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("unexpected EOF reading u64".into()));
    }
    let v = u64::from_le_bytes(data[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(v)
}

fn read_f32(data: &[u8], pos: &mut usize) -> Result<f32> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| DbError::Corruption("offset overflow reading f32".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("unexpected EOF reading f32".into()));
    }
    let v = f32::from_le_bytes(data[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(v)
}

fn read_f64(data: &[u8], pos: &mut usize) -> Result<f64> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| DbError::Corruption("offset overflow reading f64".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("unexpected EOF reading f64".into()));
    }
    let v = f64::from_le_bytes(data[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(v)
}

fn read_count(data: &[u8], pos: &mut usize) -> Result<usize> {
    let c_u64 = varint::decode_u64(data, pos)?;
    if c_u64 > MAX_SECTION_ITEMS as u64 {
        return Err(DbError::Corruption(format!(
            "section count {c_u64} exceeds safety limit {MAX_SECTION_ITEMS}"
        )));
    }
    usize::try_from(c_u64).map_err(|_| DbError::Corruption("section count exceeds usize".into()))
}

fn read_bytes(data: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    let len_u64 = varint::decode_u64(data, pos)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| DbError::Corruption("byte length exceeds usize".into()))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DbError::Corruption("byte length overflow".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("unexpected EOF reading bytes".into()));
    }
    let out = data[*pos..end].to_vec();
    *pos = end;
    Ok(out)
}

fn read_str(data: &[u8], pos: &mut usize) -> Result<String> {
    let bytes = read_bytes(data, pos)?;
    String::from_utf8(bytes)
        .map_err(|e| DbError::Corruption(format!("invalid UTF-8 string in snapshot: {e}")))
}

fn read_opt_str(data: &[u8], pos: &mut usize) -> Result<Option<String>> {
    if read_u8(data, pos)? != 0 {
        Ok(Some(read_str(data, pos)?))
    } else {
        Ok(None)
    }
}

fn read_hash(data: &[u8], pos: &mut usize) -> Result<[u8; 32]> {
    let end = pos
        .checked_add(32)
        .ok_or_else(|| DbError::Corruption("offset overflow reading hash".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("unexpected EOF reading hash".into()));
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&data[*pos..end]);
    *pos = end;
    Ok(h)
}

fn read_opt_hash(data: &[u8], pos: &mut usize) -> Result<Option<[u8; 32]>> {
    if read_u8(data, pos)? != 0 {
        Ok(Some(read_hash(data, pos)?))
    } else {
        Ok(None)
    }
}

fn read_opt_u32(data: &[u8], pos: &mut usize) -> Result<Option<u32>> {
    if read_u8(data, pos)? != 0 {
        Ok(Some(varint::decode_u64(data, pos)? as u32))
    } else {
        Ok(None)
    }
}

// ── Lightweight Embedded SQL Parser & Executor ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlAgg {
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

#[derive(Debug, Clone)]
struct SqlSelectItem {
    expr: String,
    agg: Option<SqlAgg>,
    alias: Option<String>,
    raw_label: String,
}

impl SqlSelectItem {
    fn output_name(&self) -> String {
        self.alias
            .clone()
            .unwrap_or_else(|| self.raw_label.clone())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlCmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Like,
    IsNull,
    IsNotNull,
}

#[derive(Debug, Clone)]
struct SqlPred {
    col: String,
    op: SqlCmpOp,
    val: JsonValue,
}

#[derive(Debug, Clone)]
struct ParsedSql {
    select_star: bool,
    select_items: Vec<SqlSelectItem>,
    table: String,
    where_clauses: Vec<SqlPred>,
    group_by: Vec<String>,
    order_by: Option<(String, bool)>,
    limit: Option<usize>,
}

fn default_table_columns(table: &str) -> Vec<String> {
    match table.to_ascii_lowercase().as_str() {
        "spans" => vec![
            "span_id",
            "trace_id",
            "name",
            "kind",
            "model",
            "tool_name",
            "status",
            "timestamp_ms",
            "latency_ms",
            "input_tokens",
            "output_tokens",
            "cost_usd",
            "prompt_head_hash",
            "output_text",
        ],
        "memories" => vec![
            "id",
            "user_id",
            "content",
            "valid_from_ms",
            "valid_until_ms",
            "importance",
            "active",
        ],
        "vectors" => vec!["id", "namespace", "dim", "norm", "text"],
        "sensors" => vec![
            "episode_id",
            "timestamp_ms",
            "modality",
            "dim",
            "mean",
            "min_val",
            "max_val",
        ],
        "kv_cache" => vec![
            "total_conversations",
            "total_merkle_nodes",
            "total_logical_bytes",
            "total_physical_bytes",
            "compression_dedup_ratio",
            "total_turns_ingested",
            "reused_prefix_turns",
            "kv_cache_reuse_ratio",
            "cache_bust_cliffs",
        ],
        "agent_loops" => vec!["trace_id", "step_signature", "repeat_count", "start_index"],
        "dedup_stats" => vec![
            "logical_bytes_total",
            "stored_bytes_total",
            "dedup_ratio",
            "unique_chunks",
            "total_chunk_refs",
            "unique_strings",
            "total_string_refs",
            "unique_vectors",
            "total_vector_refs",
            "frames_stored",
            "sensor_frames_stored",
        ],
        _ => Vec::new(),
    }
    .into_iter()
    .map(String::from)
    .collect()
}

#[derive(Debug, Clone, PartialEq)]
enum SqlTok {
    Ident(String),
    Str(String),
    Num(String),
    Sym(String),
}

fn tokenize_sql(sql: &str) -> Result<Vec<SqlTok>> {
    let mut toks = Vec::new();
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || c == ';' {
            i += 1;
            continue;
        }
        if c == '\'' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == '\'' {
                    if i + 1 < chars.len() && chars[i + 1] == '\'' {
                        s.push('\'');
                        i += 2;
                    } else {
                        closed = true;
                        i += 1;
                        break;
                    }
                } else {
                    s.push(chars[i]);
                    i += 1;
                }
            }
            if !closed {
                return Err(DbError::QueryParse("unterminated string literal in SQL".into()));
            }
            toks.push(SqlTok::Str(s));
            continue;
        }
        if c.is_ascii_digit()
            || (c == '-' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit())
        {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            let num: String = chars[start..i].iter().collect();
            toks.push(SqlTok::Num(num));
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            i += 1;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '.')
            {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            toks.push(SqlTok::Ident(ident));
            continue;
        }
        if i + 1 < chars.len() {
            let two: String = [c, chars[i + 1]].iter().collect();
            if matches!(two.as_str(), "!=" | "<>" | "<=" | ">=") {
                toks.push(SqlTok::Sym(two));
                i += 2;
                continue;
            }
        }
        if matches!(c, '*' | ',' | '(' | ')' | '=' | '<' | '>') {
            toks.push(SqlTok::Sym(c.to_string()));
            i += 1;
            continue;
        }
        return Err(DbError::QueryParse(format!(
            "unexpected character '{c}' in SQL"
        )));
    }
    Ok(toks)
}

fn is_kw(tok: Option<&SqlTok>, kw: &str) -> bool {
    matches!(tok, Some(SqlTok::Ident(s)) if s.eq_ignore_ascii_case(kw))
}

fn parse_edge_sql(sql: &str) -> Result<ParsedSql> {
    let toks = tokenize_sql(sql)?;
    let mut p = 0usize;
    if !is_kw(toks.get(p), "SELECT") {
        return Err(DbError::QueryParse("SQL query must start with SELECT".into()));
    }
    p += 1;

    let mut select_star = false;
    let mut select_items = Vec::new();
    if matches!(toks.get(p), Some(SqlTok::Sym(s)) if s == "*") {
        select_star = true;
        p += 1;
    } else {
        loop {
            let ident = match toks.get(p) {
                Some(SqlTok::Ident(s)) => {
                    p += 1;
                    s.clone()
                }
                _ => {
                    return Err(DbError::QueryParse(
                        "expected column or aggregate in SELECT list".into(),
                    ))
                }
            };
            let (expr, agg, raw_label) =
                if matches!(toks.get(p), Some(SqlTok::Sym(s)) if s == "(") {
                    p += 1;
                    let agg_fn = match ident.to_ascii_uppercase().as_str() {
                        "COUNT" => SqlAgg::Count,
                        "SUM" => SqlAgg::Sum,
                        "AVG" => SqlAgg::Avg,
                        "MIN" => SqlAgg::Min,
                        "MAX" => SqlAgg::Max,
                        other => {
                            return Err(DbError::QueryParse(format!(
                                "unsupported aggregate function '{other}'"
                            )))
                        }
                    };
                    let arg = match toks.get(p) {
                        Some(SqlTok::Sym(s)) if s == "*" => {
                            p += 1;
                            "*".to_string()
                        }
                        Some(SqlTok::Ident(c)) => {
                            p += 1;
                            c.clone()
                        }
                        _ => {
                            return Err(DbError::QueryParse(
                                "expected '*' or column name inside aggregate".into(),
                            ))
                        }
                    };
                    if !matches!(toks.get(p), Some(SqlTok::Sym(s)) if s == ")") {
                        return Err(DbError::QueryParse(
                            "expected ')' after aggregate argument".into(),
                        ));
                    }
                    p += 1;
                    let lbl = format!("{}({})", ident.to_ascii_uppercase(), arg);
                    (arg, Some(agg_fn), lbl)
                } else {
                    (ident.clone(), None, ident)
                };

            let alias = if is_kw(toks.get(p), "AS") {
                p += 1;
                match toks.get(p) {
                    Some(SqlTok::Ident(a)) => {
                        p += 1;
                        Some(a.clone())
                    }
                    _ => return Err(DbError::QueryParse("expected alias after AS".into())),
                }
            } else {
                None
            };

            select_items.push(SqlSelectItem {
                expr,
                agg,
                alias,
                raw_label,
            });
            if matches!(toks.get(p), Some(SqlTok::Sym(s)) if s == ",") {
                p += 1;
            } else {
                break;
            }
        }
    }

    if !is_kw(toks.get(p), "FROM") {
        return Err(DbError::QueryParse("expected FROM clause".into()));
    }
    p += 1;
    let table = match toks.get(p) {
        Some(SqlTok::Ident(t)) => {
            p += 1;
            t.clone()
        }
        _ => return Err(DbError::QueryParse("expected table name after FROM".into())),
    };

    let mut where_clauses = Vec::new();
    if is_kw(toks.get(p), "WHERE") {
        p += 1;
        loop {
            let col = match toks.get(p) {
                Some(SqlTok::Ident(c)) => {
                    p += 1;
                    c.clone()
                }
                _ => {
                    return Err(DbError::QueryParse(
                        "expected column name in WHERE predicate".into(),
                    ))
                }
            };
            let (op, val) = if is_kw(toks.get(p), "IS") {
                p += 1;
                if is_kw(toks.get(p), "NOT") {
                    p += 1;
                    if !is_kw(toks.get(p), "NULL") {
                        return Err(DbError::QueryParse("expected NULL after IS NOT".into()));
                    }
                    p += 1;
                    (SqlCmpOp::IsNotNull, JsonValue::Null)
                } else if is_kw(toks.get(p), "NULL") {
                    p += 1;
                    (SqlCmpOp::IsNull, JsonValue::Null)
                } else {
                    return Err(DbError::QueryParse("expected NULL or NOT NULL after IS".into()));
                }
            } else {
                let cmp = if is_kw(toks.get(p), "LIKE") {
                    p += 1;
                    SqlCmpOp::Like
                } else {
                    match toks.get(p) {
                        Some(SqlTok::Sym(s)) => {
                            p += 1;
                            match s.as_str() {
                                "=" => SqlCmpOp::Eq,
                                "!=" | "<>" => SqlCmpOp::Ne,
                                "<" => SqlCmpOp::Lt,
                                "<=" => SqlCmpOp::Le,
                                ">" => SqlCmpOp::Gt,
                                ">=" => SqlCmpOp::Ge,
                                _ => {
                                    return Err(DbError::QueryParse(format!(
                                        "unsupported comparison operator '{s}'"
                                    )))
                                }
                            }
                        }
                        _ => {
                            return Err(DbError::QueryParse(
                                "expected comparison operator in WHERE".into(),
                            ))
                        }
                    }
                };
                let lit = match toks.get(p) {
                    Some(SqlTok::Str(s)) => {
                        p += 1;
                        JsonValue::String(s.clone())
                    }
                    Some(SqlTok::Num(n)) => {
                        p += 1;
                        if n.contains('.') {
                            JsonValue::Float(n.parse::<f64>().map_err(|_| {
                                DbError::QueryParse(format!("invalid float literal '{n}'"))
                            })?)
                        } else {
                            JsonValue::Int(n.parse::<i64>().map_err(|_| {
                                DbError::QueryParse(format!("invalid int literal '{n}'"))
                            })?)
                        }
                    }
                    Some(SqlTok::Ident(b)) if b.eq_ignore_ascii_case("true") => {
                        p += 1;
                        JsonValue::Bool(true)
                    }
                    Some(SqlTok::Ident(b)) if b.eq_ignore_ascii_case("false") => {
                        p += 1;
                        JsonValue::Bool(false)
                    }
                    Some(SqlTok::Ident(b)) if b.eq_ignore_ascii_case("null") => {
                        p += 1;
                        JsonValue::Null
                    }
                    _ => {
                        return Err(DbError::QueryParse(
                            "expected literal value in WHERE clause".into(),
                        ))
                    }
                };
                (cmp, lit)
            };
            where_clauses.push(SqlPred { col, op, val });
            if is_kw(toks.get(p), "AND") {
                p += 1;
            } else {
                break;
            }
        }
    }

    let mut group_by = Vec::new();
    if is_kw(toks.get(p), "GROUP") {
        p += 1;
        if !is_kw(toks.get(p), "BY") {
            return Err(DbError::QueryParse("expected BY after GROUP".into()));
        }
        p += 1;
        loop {
            match toks.get(p) {
                Some(SqlTok::Ident(c)) => {
                    p += 1;
                    group_by.push(c.clone());
                }
                _ => return Err(DbError::QueryParse("expected column in GROUP BY".into())),
            }
            if matches!(toks.get(p), Some(SqlTok::Sym(s)) if s == ",") {
                p += 1;
            } else {
                break;
            }
        }
    }

    let mut order_by = None;
    if is_kw(toks.get(p), "ORDER") {
        p += 1;
        if !is_kw(toks.get(p), "BY") {
            return Err(DbError::QueryParse("expected BY after ORDER".into()));
        }
        p += 1;
        let col = match toks.get(p) {
            Some(SqlTok::Ident(c)) => {
                p += 1;
                if matches!(toks.get(p), Some(SqlTok::Sym(s)) if s == "(") {
                    p += 1;
                    let arg = match toks.get(p) {
                        Some(SqlTok::Sym(s)) if s == "*" => {
                            p += 1;
                            "*".to_string()
                        }
                        Some(SqlTok::Ident(a)) => {
                            p += 1;
                            a.clone()
                        }
                        _ => {
                            return Err(DbError::QueryParse(
                                "expected aggregate arg in ORDER BY".into(),
                            ))
                        }
                    };
                    if !matches!(toks.get(p), Some(SqlTok::Sym(s)) if s == ")") {
                        return Err(DbError::QueryParse("expected ')' in ORDER BY".into()));
                    }
                    p += 1;
                    format!("{}({})", c.to_ascii_uppercase(), arg)
                } else {
                    c.clone()
                }
            }
            _ => return Err(DbError::QueryParse("expected column in ORDER BY".into())),
        };
        let desc = if is_kw(toks.get(p), "DESC") {
            p += 1;
            true
        } else {
            if is_kw(toks.get(p), "ASC") {
                p += 1;
            }
            false
        };
        order_by = Some((col, desc));
    }

    let mut limit = None;
    if is_kw(toks.get(p), "LIMIT") {
        p += 1;
        match toks.get(p) {
            Some(SqlTok::Num(n)) => {
                p += 1;
                limit = Some(
                    n.parse::<usize>()
                        .map_err(|_| DbError::QueryParse(format!("invalid LIMIT '{n}'")))?,
                );
            }
            _ => return Err(DbError::QueryParse("expected integer after LIMIT".into())),
        }
    }

    if p < toks.len() {
        return Err(DbError::QueryParse(format!(
            "unexpected trailing SQL token: {:?}",
            toks[p]
        )));
    }

    Ok(ParsedSql {
        select_star,
        select_items,
        table,
        where_clauses,
        group_by,
        order_by,
        limit,
    })
}

fn eval_sql_pred(row: &BTreeMap<String, JsonValue>, pred: &SqlPred) -> bool {
    let val = row.get(&pred.col).unwrap_or(&JsonValue::Null);
    match pred.op {
        SqlCmpOp::IsNull => matches!(val, JsonValue::Null),
        SqlCmpOp::IsNotNull => !matches!(val, JsonValue::Null),
        SqlCmpOp::Like => {
            let (Some(hay), Some(pat)) = (val.as_str(), pred.val.as_str()) else {
                return false;
            };
            sql_like_match(hay, pat)
        }
        SqlCmpOp::Eq => cmp_json_values(val, &pred.val) == std::cmp::Ordering::Equal,
        SqlCmpOp::Ne => cmp_json_values(val, &pred.val) != std::cmp::Ordering::Equal,
        SqlCmpOp::Lt => {
            !matches!(val, JsonValue::Null)
                && cmp_json_values(val, &pred.val) == std::cmp::Ordering::Less
        }
        SqlCmpOp::Le => {
            !matches!(val, JsonValue::Null)
                && cmp_json_values(val, &pred.val) != std::cmp::Ordering::Greater
        }
        SqlCmpOp::Gt => {
            !matches!(val, JsonValue::Null)
                && cmp_json_values(val, &pred.val) == std::cmp::Ordering::Greater
        }
        SqlCmpOp::Ge => {
            !matches!(val, JsonValue::Null)
                && cmp_json_values(val, &pred.val) != std::cmp::Ordering::Less
        }
    }
}

fn sql_like_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

fn cmp_json_values(a: &JsonValue, b: &JsonValue) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => Ordering::Equal,
        (JsonValue::Null, _) => Ordering::Less,
        (_, JsonValue::Null) => Ordering::Greater,
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x.cmp(y),
        (JsonValue::Int(x), JsonValue::Int(y)) => x.cmp(y),
        (JsonValue::Float(x), JsonValue::Float(y)) => x.total_cmp(y),
        (JsonValue::Int(x), JsonValue::Float(y)) => (*x as f64).total_cmp(y),
        (JsonValue::Float(x), JsonValue::Int(y)) => x.total_cmp(&(*y as f64)),
        (JsonValue::String(x), JsonValue::String(y)) => x.cmp(y),
        _ => a.to_canonical_string().cmp(&b.to_canonical_string()),
    }
}

fn eval_select_agg(group: &[&BTreeMap<String, JsonValue>], item: &SqlSelectItem) -> JsonValue {
    match item.agg {
        None => group
            .first()
            .and_then(|r| r.get(&item.expr))
            .cloned()
            .unwrap_or(JsonValue::Null),
        Some(SqlAgg::Count) => {
            if item.expr == "*" {
                JsonValue::Int(group.len() as i64)
            } else {
                let c = group
                    .iter()
                    .filter(|r| !matches!(r.get(&item.expr), None | Some(JsonValue::Null)))
                    .count();
                JsonValue::Int(c as i64)
            }
        }
        Some(SqlAgg::Sum) => {
            let mut sum = 0.0f64;
            let mut has_val = false;
            for r in group {
                if let Some(v) = r.get(&item.expr).and_then(JsonValue::as_f64) {
                    sum += v;
                    has_val = true;
                }
            }
            if has_val {
                JsonValue::Float(sum)
            } else {
                JsonValue::Null
            }
        }
        Some(SqlAgg::Avg) => {
            let mut sum = 0.0f64;
            let mut cnt = 0u64;
            for r in group {
                if let Some(v) = r.get(&item.expr).and_then(JsonValue::as_f64) {
                    sum += v;
                    cnt += 1;
                }
            }
            if cnt > 0 {
                JsonValue::Float(sum / cnt as f64)
            } else {
                JsonValue::Null
            }
        }
        Some(SqlAgg::Min) => group
            .iter()
            .filter_map(|r| r.get(&item.expr))
            .filter(|v| !matches!(v, JsonValue::Null))
            .min_by(|a, b| cmp_json_values(a, b))
            .cloned()
            .unwrap_or(JsonValue::Null),
        Some(SqlAgg::Max) => group
            .iter()
            .filter_map(|r| r.get(&item.expr))
            .filter(|v| !matches!(v, JsonValue::Null))
            .max_by(|a, b| cmp_json_values(a, b))
            .cloned()
            .unwrap_or(JsonValue::Null),
    }
}

// ── Unit Tests ───────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_prefix_dedup_and_kv_cache_cliff() {
        let mut db = TrajectEdgeDb::new();
        let system_prompt = "You are an embedded autonomous robotics & coding assistant. ".repeat(20);
        let mut convo = vec![("system".to_string(), system_prompt)];
        let mut last_head = String::new();

        for turn in 1..=50 {
            convo.push((
                "user".to_string(),
                format!("Turn {turn}: analyze telemetry window #{turn} and check joint limits."),
            ));
            convo.push((
                "assistant".to_string(),
                format!("Turn {turn} analysis complete: torque nominal across all 6 actuators."),
            ));
            let res = db.ingest_messages(
                "trace-local-1",
                &convo,
                EdgeSpanMeta {
                    model: Some("llama-3.2-3b-q4".into()),
                    latency_ms: 45.0,
                    input_tokens: (turn * 120) as u64,
                    output_tokens: 40,
                    ..Default::default()
                },
            );
            last_head = res.head_hash;
            if turn > 1 {
                assert!(res.kv_cache_reuse_ratio > 0.5);
            }
        }

        // Lossless conversation reconstruction in O(turns)
        let reconstructed = db.reconstruct_conversation(&last_head).unwrap();
        assert_eq!(reconstructed, convo);

        // 50-turn growing conversation must achieve > 10x dedup+compression ratio!
        let kv = db.kv_cache_stats();
        assert_eq!(kv.total_conversations, 50);
        assert_eq!(kv.total_merkle_nodes, convo.len());
        assert!(
            kv.compression_dedup_ratio > 10.0,
            "expected >10x ratio, got {:.2}x",
            kv.compression_dedup_ratio
        );
        assert!(kv.kv_cache_reuse_ratio > 0.90);
        assert!(kv.cache_bust_cliffs.is_empty());

        // Mutate the system prompt (turn 0) -> triggers KV-cache bust cliff!
        let mut busted = convo.clone();
        busted[0].1 = "MUTATED SYSTEM PROMPT WITH TIMESTAMP 12345".to_string();
        let cliff_res = db.ingest_messages("trace-local-1", &busted, EdgeSpanMeta::default());
        assert_eq!(cliff_res.kv_cache_reuse_ratio, 0.0);
        assert_eq!(db.kv_cache_stats().cache_bust_cliffs.len(), 1);
    }

    #[test]
    fn test_universal_dedup_fastcdc_blobs_and_tool_outputs() {
        let mut db = TrajectEdgeDb::new();
        // Build a 64 KiB pseudo-random document with realistic structure
        let mut doc = Vec::with_capacity(65_536);
        let mut st = 0x1234_5678_9ABC_DEF0u64;
        for i in 0..1024 {
            st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let line = format!("REC-{i:04}: sensor_hash={st:016x} payload=telemetry_block\n");
            doc.extend_from_slice(line.as_bytes());
        }
        let h1 = db.put_blob(&doc);
        assert_eq!(db.get_blob(&h1).unwrap(), doc);

        // Prepend 73 bytes (shifts every single byte offset!) -> FastCDC MUST still dedup >80% of chunks!
        let mut shifted = b"INSERTED_HEADER_THAT_SHIFTS_ALL_OFFSETS_BY_73_BYTES_FOR_FASTCDC_TEST!!!\n".to_vec();
        shifted.extend_from_slice(&doc);
        let h2 = db.put_blob(&shifted);
        assert_ne!(h1, h2);
        assert_eq!(db.get_blob(&h2).unwrap(), shifted);

        let d = db.dedup_stats();
        assert!(
            d.total_chunk_refs > d.unique_chunks as u64,
            "FastCDC must reuse shifted chunks: refs={} unique={}",
            d.total_chunk_refs,
            d.unique_chunks
        );

        // Also ingest same document as tool_result across 20 spans -> zero extra chunk bytes!
        let doc_str = String::from_utf8(doc.clone()).unwrap();
        let chunks_before = db.dedup_stats().unique_chunks;
        for i in 0..20 {
            db.ingest_span(EdgeSpan {
                trace_id: "tr-tools".into(),
                name: "read_manual".into(),
                kind: "tool".into(),
                tool_name: Some("fs_read".into()),
                tool_args: Some(r#"{"path":"/etc/robot.cfg"}"#.into()),
                tool_result: Some(doc_str.clone()),
                output_text: Some(format!("read {i} ok")),
                ..Default::default()
            })
            .unwrap();
        }
        let d_after = db.dedup_stats();
        assert!(d_after.unique_chunks <= chunks_before + 22);
        assert!(
            d_after.dedup_ratio > 10.0,
            "expected >10x universal dedup ratio across repeated tool outputs, got {:.2}x",
            d_after.dedup_ratio
        );
    }

    #[test]
    fn test_temporal_frame_delta_deduplication() {
        let mut db = TrajectEdgeDb::new();
        // Simulated 64x64 RGBA8 screen capture (16,384 bytes) with smooth gradient
        let mut frame0 = vec![0u8; 64 * 64 * 4];
        for (i, b) in frame0.iter_mut().enumerate() {
            *b = ((i * 31 + 17) % 251) as u8;
        }
        let mut prev_hash = db
            .put_frame(&frame0, None, 64, 64, "rgba8")
            .unwrap();
        assert_eq!(db.get_frame(&prev_hash).unwrap(), frame0);

        // 25 subsequent frames where only a tiny cursor/HUD region (256 bytes = 1.5%) changes!
        let mut cur = frame0.clone();
        let mut hashes = vec![prev_hash.clone()];
        for step in 1..=25u8 {
            for px in 0..256 {
                cur[1000 + px] = cur[1000 + px].wrapping_add(step);
            }
            let h = db
                .put_frame(&cur, Some(&prev_hash), 64, 64, "rgba8")
                .unwrap();
            assert_eq!(db.get_frame(&h).unwrap(), cur);
            prev_hash = h.clone();
            hashes.push(h);
        }

        // Verify frame0 and final frame both reconstruct bit-for-bit losslessly
        assert_eq!(db.get_frame(&hashes[0]).unwrap(), frame0);
        assert_eq!(db.get_frame(hashes.last().unwrap()).unwrap(), cur);

        let d = db.dedup_stats();
        let frame_ratio = d.frame_logical_bytes as f64 / d.frame_stored_bytes.max(1) as f64;
        assert!(
            frame_ratio > 10.0,
            "expected >10x temporal frame-delta compression, got {:.2}x (logical={}, stored={})",
            frame_ratio,
            d.frame_logical_bytes,
            d.frame_stored_bytes
        );
    }

    #[test]
    fn test_vector_dedup_sq8_and_hybrid_rrf_search() {
        let mut db = TrajectEdgeDb::new();
        let emb_a: Vec<f32> = (0..64).map(|i| if i < 32 { 1.0 } else { -0.2 }).collect();
        let emb_b: Vec<f32> = (0..64).map(|i| if i >= 32 { 1.0 } else { -0.2 }).collect();

        // Insert duplicate embeddings across multiple docs -> VectorPool deduplicates them!
        db.upsert_vector(
            "doc-battery",
            "manual",
            &emb_a,
            Some("Lithium battery voltage thermal shutdown procedure"),
            BTreeMap::new(),
        )
        .unwrap();
        db.upsert_vector(
            "doc-battery-copy",
            "manual",
            &emb_a,
            Some("Backup battery power management"),
            BTreeMap::new(),
        )
        .unwrap();
        db.upsert_vector(
            "doc-lidar",
            "manual",
            &emb_b,
            Some("LiDAR point cloud calibration matrix"),
            BTreeMap::new(),
        )
        .unwrap();

        let d = db.dedup_stats();
        assert_eq!(d.unique_vectors, 2);
        assert_eq!(d.total_vector_refs, 3);
        assert!(d.vector_logical_bytes > d.vector_stored_bytes * 3);

        // Vector search (SQ8 + sign sketch)
        let vhits = db.search_vectors(&emb_a, Some("manual"), 2);
        assert_eq!(vhits.len(), 2);
        assert!(vhits[0].score > 0.99);

        // NaN query must never panic
        assert!(db.search_vectors(&[f32::NAN; 64], None, 5).is_empty());

        // Hybrid RRF fuses BM25 ("thermal shutdown") + vector (`emb_a`) -> `doc-battery` wins decisively!
        let hhits = db.hybrid_search("thermal shutdown battery", Some(&emb_a), Some("manual"), 3);
        assert_eq!(hhits[0].id, "doc-battery");
    }

    #[test]
    fn test_bitemporal_memory_and_graph_recall() {
        let mut db = TrajectEdgeDb::new();
        db.remember(
            "m1",
            "u1",
            "User lives in Austin Texas",
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            1000,
            0.8,
        )
        .unwrap();
        db.invalidate_memory("m1", 2000);
        db.remember(
            "m2",
            "u1",
            "User moved to Tokyo Japan",
            Some(vec![0.9, 0.4, 0.0, 0.0]),
            2000,
            0.95,
        )
        .unwrap();
        db.remember(
            "m3",
            "u1",
            "User prefers dark mode and Rust",
            Some(vec![0.0, 0.0, 1.0, 0.0]),
            1500,
            0.9,
        )
        .unwrap();
        db.add_memory_edge("m2", "supersedes", "m1");
        db.add_memory_edge("m2", "same_user_pref", "m3");

        // As of t=1500: m1 is valid, m2 is NOT yet valid!
        let past = db.recall_memory("u1", "lives Austin Tokyo", None, Some(1500), 5);
        assert_eq!(past.len(), 1);
        assert_eq!(past[0].id, "m1");

        // Current (as_of=None): m1 is invalidated, m2 is returned with 1-hop neighbor m3!
        let current = db.recall_memory(
            "u1",
            "Tokyo",
            Some(&[0.9, 0.4, 0.0, 0.0]),
            None,
            5,
        );
        assert_eq!(current[0].id, "m2");
        assert!(current[0].neighbors.iter().any(|n| n.target_id == "m3" && n.relation == "same_user_pref"));
    }

    #[test]
    fn test_trajectory_match_loop_detector_and_robotics_sensor_ring() {
        let mut db = TrajectEdgeDb::new();
        for i in 0..5 {
            db.ingest_span(EdgeSpan {
                trace_id: "tr-stuck".into(),
                name: "web_search".into(),
                kind: "tool".into(),
                tool_name: Some("search_api".into()),
                status: if i == 4 { "error".into() } else { "ok".into() },
                timestamp_ms: 100 + i as u64,
                ..Default::default()
            })
            .unwrap();
        }
        db.ingest_span(EdgeSpan {
            trace_id: "tr-good".into(),
            name: "plan".into(),
            kind: "llm".into(),
            timestamp_ms: 10,
            ..Default::default()
        })
        .unwrap();
        db.ingest_span(EdgeSpan {
            trace_id: "tr-good".into(),
            name: "exec".into(),
            kind: "tool".into(),
            tool_name: Some("motor_move".into()),
            timestamp_ms: 20,
            ..Default::default()
        })
        .unwrap();

        assert_eq!(
            db.match_trajectory("llm -> tool:motor_move"),
            vec!["tr-good".to_string()]
        );
        let loops = db.detect_agent_loops(3);
        assert_eq!(loops.len(), 1);
        assert_eq!(loops[0].trace_id, "tr-stuck");
        assert_eq!(loops[0].repeat_count, 5);

        // Robotics sensor ring with smooth telemetry + eviction wraparound
        db.set_max_sensor_frames(100);
        let mut expected = Vec::new();
        for step in 0..120u64 {
            // 16 channels where 15 channels stay steady and 1 channel drifts smoothly!
            let mut vals = vec![9.81f32; 16];
            vals[0] = 1.0 + (step as f32) * 0.001;
            expected.push((step + 1, vals.clone()));
            db.ingest_sensor_frame("ep-drone-1", step + 1, "imu_16ch", vals);
        }
        let decoded = db
            .get_sensor_frames(Some("ep-drone-1"), Some("imu_16ch"))
            .unwrap();
        assert_eq!(decoded.len(), 100);
        // Bit-exact lossless check after ring wraparound eviction!
        for (got, (exp_ts, exp_vals)) in decoded.iter().zip(expected[20..].iter()) {
            assert_eq!(got.timestamp_ms, *exp_ts);
            for (&a, &b) in got.values.iter().zip(exp_vals.iter()) {
                assert_eq!(a.to_bits(), b.to_bits());
            }
        }
        let d = db.dedup_stats();
        let sensor_ratio = d.sensor_logical_bytes as f64 / d.sensor_stored_bytes.max(1) as f64;
        assert!(
            sensor_ratio > 4.0,
            "expected >4x lossless sensor XOR+RLE ratio, got {:.2}x",
            sensor_ratio
        );
    }

    #[test]
    fn test_embedded_sql_and_tedge_snapshot_security() {
        let mut db = TrajectEdgeDb::new();
        for i in 0..10 {
            db.ingest_span(EdgeSpan {
                trace_id: format!("tr-{}", i % 3),
                name: "generate".into(),
                kind: "llm".into(),
                model: Some(if i % 2 == 0 { "gemma-3-4b" } else { "qwen-3-8b" }.into()),
                status: if i == 9 { "error".into() } else { "ok".into() },
                latency_ms: (i as f64 + 1.0) * 10.0,
                cost_usd: 0.002,
                timestamp_ms: 1000 + i as u64,
                ..Default::default()
            })
            .unwrap();
        }

        // GROUP BY + aggregates + ORDER BY + LIMIT
        let qr = db
            .query_sql(
                "SELECT model, COUNT(*) AS cnt, AVG(latency_ms) AS avg_lat \
                 FROM spans WHERE status = 'ok' GROUP BY model ORDER BY cnt DESC LIMIT 2",
            )
            .unwrap();
        assert_eq!(qr.columns, vec!["model", "cnt", "avg_lat"]);
        assert_eq!(qr.rows.len(), 2);
        assert_eq!(qr.rows[0][0], JsonValue::String("gemma-3-4b".into()));
        assert_eq!(qr.rows[0][1], JsonValue::Int(5));

        // dedup_stats virtual table
        let dr = db.query_sql("SELECT dedup_ratio, unique_strings FROM dedup_stats").unwrap();
        assert_eq!(dr.rows.len(), 1);

        // Snapshot roundtrip
        let snap = db.to_bytes().unwrap();
        assert_eq!(&snap[0..4], &EDGE_MAGIC);
        let restored = TrajectEdgeDb::from_bytes(&snap).unwrap();
        assert_eq!(restored.stats().spans, 10);
        let qr2 = restored
            .query_sql("SELECT COUNT(*) FROM spans WHERE status = 'error'")
            .unwrap();
        assert_eq!(qr2.rows[0][0], JsonValue::Int(1));

        // Bit-flip corruption MUST be caught by CRC32C BEFORE decompression
        let mut corrupted = snap.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        let err = TrajectEdgeDb::from_bytes(&corrupted).unwrap_err();
        assert_eq!(err.error_code(), "ERR_CORRUPTION");

        // Zip-bomb header rejection (> 256 MiB raw_len)
        let mut bomb = snap.clone();
        let huge = (MAX_EDGE_SNAPSHOT_BYTES as u32) + 1;
        bomb[6..10].copy_from_slice(&huge.to_le_bytes());
        let err2 = TrajectEdgeDb::from_bytes(&bomb).unwrap_err();
        assert_eq!(err2.error_code(), "ERR_PAYLOAD_TOO_LARGE");

        // NDJSON roundtrip sync
        let ndjson = db.export_spans_ndjson();
        let mut synced = TrajectEdgeDb::new();
        let imported = synced.import_spans_ndjson(&ndjson).unwrap();
        assert_eq!(imported, 10);
    }

    #[test]
    fn test_universal_dedup_all_six_categories_and_snapshot_persistence() {
        let mut db = TrajectEdgeDb::new();

        // 1. Prompt Merkle-DAG dedup
        let sys = "Edge universal deduplication system prompt. ".repeat(15);
        let mut convo = vec![("system".to_string(), sys)];
        let mut head = String::new();
        for t in 1..=15 {
            convo.push(("user".into(), format!("question {t}")));
            convo.push(("assistant".into(), format!("answer {t}")));
            head = db
                .ingest_messages(
                    "tr-uni",
                    &convo,
                    EdgeSpanMeta {
                        model: Some("edge-3b".into()),
                        ..Default::default()
                    },
                )
                .head_hash;
        }

        // 2. FastCDC shifted documents & repeated tool outputs
        let mut big_doc = Vec::new();
        let mut rng = 0xCAFE_BABEu64;
        for i in 0..512 {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            big_doc.extend_from_slice(format!("entry-{i:04}:{rng:016x}\n").as_bytes());
        }
        let h_doc1 = db.put_blob(&big_doc);
        let mut shifted_doc = b"PREPEND_42_BYTES_SHIFTING_EVERY_OFFSET!!\n".to_vec();
        shifted_doc.extend_from_slice(&big_doc);
        let h_doc2 = db.put_blob(&shifted_doc);

        // 3. Temporal XOR-delta frames
        let mut frame = vec![0x5Au8; 8192];
        let mut fh = db.put_frame(&frame, None, 64, 32, "rgba8").unwrap();
        for s in 1..=12u8 {
            frame[500 + (s as usize)] ^= s;
            fh = db.put_frame(&frame, Some(&fh), 64, 32, "rgba8").unwrap();
        }

        // 4. Global string interning + 5. Identical vector dedup across vectors & memories
        let shared_emb: Vec<f32> = (0..64).map(|i| ((i as f32) - 32.0) / 32.0).collect();
        for i in 0..320 {
            let mut v = shared_emb.clone();
            if i >= 10 {
                v[i % 64] = -v[i % 64];
            }
            let mut meta = BTreeMap::new();
            meta.insert("source".into(), JsonValue::String("on_device_rag".into()));
            db.upsert_vector(
                &format!("v-{i}"),
                "rag",
                &v,
                Some("shared edge rag document"),
                meta,
            )
            .unwrap();
        }
        db.remember(
            "mem-shared",
            "user-edge",
            "shared edge rag document",
            Some(shared_emb.clone()),
            500,
            0.9,
        )
        .unwrap();

        // 6. Smooth robotics sensors
        let mut last_sensor = vec![0.0f32; 16];
        for step in 0..40u64 {
            let mut s = vec![1.25f32; 16];
            s[2] = 0.5 + (step as f32) * 0.01;
            last_sensor = s.clone();
            db.ingest_sensor_frame("ep-uni", step + 1, "joint_pos", s);
        }

        let d = db.dedup_stats();
        assert!(d.total_chunk_refs > d.unique_chunks as u64);
        assert!(d.total_string_refs > d.unique_strings as u64 * 10);
        assert!(d.total_vector_refs > d.unique_vectors as u64);
        assert!(d.frame_logical_bytes > d.frame_stored_bytes * 5);
        assert!(d.sensor_logical_bytes > d.sensor_stored_bytes * 4);
        assert!(d.dedup_ratio > 3.0);

        // High-cardinality (>256) cosine search exercises 1-bit Hamming prefilter + rerank
        let hits = db.search_vectors(&shared_emb, Some("rag"), 5);
        assert_eq!(hits.len(), 5);
        assert!(hits[0].score > 0.99);

        // Full snapshot roundtrip (and atomic save_file/open_file on non-wasm32)
        #[cfg(not(target_arch = "wasm32"))]
        let restored = {
            let tmp = std::env::temp_dir().join(format!(
                "trajectdb_edge_test_{}.tedge",
                std::process::id()
            ));
            let written = db.save_file(&tmp).unwrap();
            assert!(written > 14);
            let loaded = TrajectEdgeDb::open_file(&tmp).unwrap();
            let _ = fs::remove_file(&tmp);
            loaded
        };
        #[cfg(target_arch = "wasm32")]
        let restored = TrajectEdgeDb::from_bytes(&db.to_bytes().unwrap()).unwrap();

        assert_eq!(restored.reconstruct_conversation(&head).unwrap(), convo);
        assert_eq!(restored.get_blob(&h_doc1).unwrap(), big_doc);
        assert_eq!(restored.get_blob(&h_doc2).unwrap(), shifted_doc);
        assert_eq!(restored.get_frame(&fh).unwrap(), frame);
        let sensors = restored
            .get_sensor_frames(Some("ep-uni"), Some("joint_pos"))
            .unwrap();
        assert_eq!(sensors.len(), 40);
        for (&a, &b) in sensors.last().unwrap().values.iter().zip(last_sensor.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }
        assert_eq!(
            restored.recall_memory("user-edge", "edge rag", None, None, 3)[0].id,
            "mem-shared"
        );
    }

    #[test]
    fn test_sensor_ring_eviction_never_orphans_delta_frames() {
        // Capacity 1: every new frame on the same stream evicts its own prior frame!
        let mut db = TrajectEdgeDb::new();
        db.set_max_sensor_frames(1);
        db.ingest_sensor_frame("ep-1", 1, "imu", vec![1.0, 2.0, 3.0]);
        db.ingest_sensor_frame("ep-1", 2, "imu", vec![1.0, 2.01, 3.0]);
        let frames = db.get_sensor_frames(Some("ep-1"), Some("imu")).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].values, vec![1.0, 2.01, 3.0]);
        let snap = db.to_bytes().unwrap();
        let restored = TrajectEdgeDb::from_bytes(&snap).unwrap();
        assert_eq!(
            restored.get_sensor_frames(Some("ep-1"), Some("imu")).unwrap()[0].values,
            vec![1.0, 2.01, 3.0]
        );

        // Capacity 3: 1 frame of stream A + 2 frames of stream B + 2nd frame of stream A
        // evicts stream A's sole keyframe before encoding stream A's new frame!
        let mut db2 = TrajectEdgeDb::new();
        db2.set_max_sensor_frames(3);
        db2.ingest_sensor_frame("ep-a", 1, "imu", vec![0.1, 0.2]);
        db2.ingest_sensor_frame("ep-b", 2, "imu", vec![9.0, 8.0]);
        db2.ingest_sensor_frame("ep-b", 3, "imu", vec![9.0, 8.1]);
        db2.ingest_sensor_frame("ep-a", 4, "imu", vec![0.1, 0.25]);
        let fa = db2.get_sensor_frames(Some("ep-a"), Some("imu")).unwrap();
        assert_eq!(fa.len(), 1);
        assert_eq!(fa[0].values, vec![0.1, 0.25]);
        let snap2 = db2.to_bytes().unwrap();
        let restored2 = TrajectEdgeDb::from_bytes(&snap2).unwrap();
        assert_eq!(
            restored2.get_sensor_frames(Some("ep-a"), Some("imu")).unwrap()[0].values,
            vec![0.1, 0.25]
        );
    }

    #[test]
    fn test_snapshot_parser_rejects_overflows_and_zip_bombs() {
        // 1. read_bytes with u64::MAX length must return Err, never wrap/panic!
        let mut crafted = Vec::new();
        varint::encode_u64(u64::MAX, &mut crafted);
        let mut pos = 0usize;
        assert!(read_bytes(&crafted, &mut pos).is_err());

        // 2. decode_sensor_values keyframe with dim overflow must return Err, never OOM!
        assert!(decode_sensor_values(true, usize::MAX / 2, &[], None).is_err());

        // 3. decode_sensor_values delta with run == 0 or wrapping run must return Err!
        let mut rle_zero = vec![0u8];
        varint::encode_u64(0, &mut rle_zero);
        assert!(decode_sensor_values(false, 4, &rle_zero, Some(&[1.0; 4])).is_err());

        let mut rle_wrap = vec![0u8];
        varint::encode_u64(1, &mut rle_wrap);
        rle_wrap.push(0u8);
        varint::encode_u64(u64::MAX, &mut rle_wrap);
        assert!(decode_sensor_values(false, 4, &rle_wrap, Some(&[1.0; 4])).is_err());

        // 4. Uncompressed snapshot with mismatched declared raw_len rejected cleanly!
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&EDGE_MAGIC);
        hdr.push(EDGE_VERSION);
        hdr.push(0); // uncompressed
        hdr.extend_from_slice(&1000u32.to_le_bytes());
        let body = b"short";
        hdr.extend_from_slice(&crc32c(body).to_le_bytes());
        hdr.extend_from_slice(body);
        assert!(TrajectEdgeDb::from_bytes(&hdr).is_err());
    }

    #[test]
    fn test_wal_in_memory_roundtrip_and_torn_tail_recovery() {
        let mut src = TrajectEdgeDb::new();
        src.enable_wal(true);

        // Exercise ALL 9 WAL-logged mutation types
        let mut convo = vec![
            ("system".to_string(), "You are an offline drone copilot.".repeat(8)),
            ("user".to_string(), "Check battery voltage and motor temperatures.".to_string()),
        ];
        let r1 = src.ingest_messages(
            "tr-wal",
            &convo,
            EdgeSpanMeta {
                span_id: Some("sp-msg-1".into()),
                model: Some("phi-4-mini".into()),
                latency_ms: 19.5,
                timestamp_ms: 1000,
                ..Default::default()
            },
        );
        convo.push(("assistant".to_string(), "Battery 94%, motors nominal.".to_string()));
        convo.push(("user".to_string(), "Initiate autonomous hover.".to_string()));
        let r2 = src.ingest_messages(
            "tr-wal",
            &convo,
            EdgeSpanMeta {
                span_id: Some("sp-msg-2".into()),
                model: Some("phi-4-mini".into()),
                latency_ms: 14.2,
                timestamp_ms: 2000,
                ..Default::default()
            },
        );
        src.ingest_span(EdgeSpan {
            span_id: "sp-tool-1".into(),
            trace_id: "tr-wal".into(),
            name: "read_imu".into(),
            kind: "tool".into(),
            tool_name: Some("imu_poll".into()),
            tool_result: Some("pitch=0.01,roll=-0.02".into()),
            timestamp_ms: 2100,
            ..Default::default()
        })
        .unwrap();
        let blob_h = src.put_blob(b"calibration-table-v1-exact-bytes");
        let _blob_dup = src.put_blob(b"calibration-table-v1-exact-bytes");

        let mut frame0 = vec![0x33u8; 2048];
        let fh0 = src.put_frame(&frame0, None, 32, 16, "rgba8").unwrap();
        frame0[100] ^= 0xFF;
        let fh1 = src.put_frame(&frame0, Some(&fh0), 32, 16, "rgba8").unwrap();

        src.upsert_vector(
            "vec-1",
            "docs",
            &[1.0, 0.25, -0.5, 0.75],
            Some("autonomous hover safety checklist"),
            BTreeMap::new(),
        )
        .unwrap();
        src.remember("m1", "pilot", "Home pad is at 37.77,-122.41", None, 1000, 0.9)
            .unwrap();
        src.remember("m2", "pilot", "Wind gust warning 18kt", None, 1500, 0.8)
            .unwrap();
        src.invalidate_memory("m1", 2500);
        src.add_memory_edge("m2", "relates_to", "m1");
        src.ingest_sensor_frame("ep-1", 3000, "imu", vec![0.1, 0.2, 9.81, 0.0]);

        let wal_bytes = src.export_wal_bytes();
        assert!(wal_bytes.starts_with(&EDGE_WAL_MAGIC));
        assert_eq!(wal_bytes[4], EDGE_WAL_VERSION);
        let ws = src.wal_stats();
        assert!(ws.enabled);
        assert_eq!(ws.frames_since_checkpoint, 13);

        // 1. Clean in-memory WAL replay reproduces exact state
        let mut dst = TrajectEdgeDb::new();
        let rep = dst.apply_wal_bytes(&wal_bytes).unwrap();
        assert_eq!(rep.frames_replayed, 13);
        assert_eq!(rep.truncated_tail_bytes, 0);
        assert_eq!(rep.valid_bytes, wal_bytes.len());
        assert_eq!(dst.reconstruct_conversation(&r1.head_hash).unwrap().len(), 2);
        assert_eq!(dst.reconstruct_conversation(&r2.head_hash).unwrap(), convo);
        assert_eq!(dst.get_blob(&blob_h).unwrap(), b"calibration-table-v1-exact-bytes");
        assert_eq!(dst.get_frame(&fh1).unwrap(), frame0);
        assert_eq!(dst.search_vectors(&[1.0, 0.25, -0.5, 0.75], Some("docs"), 1)[0].id, "vec-1");
        assert_eq!(dst.recall_memory("pilot", "wind", None, None, 5).len(), 1);
        assert_eq!(dst.recall_memory("pilot", "home", None, Some(1500), 5)[0].id, "m1");
        assert_eq!(
            dst.get_sensor_frames(Some("ep-1"), Some("imu")).unwrap()[0].values,
            vec![0.1, 0.2, 9.81, 0.0]
        );

        // 2. Torn-tail crash recovery: append a half-written frame + random trailing garbage!
        let mut torn = wal_bytes.clone();
        torn.extend_from_slice(&EDGE_WAL_FRAME_MAGIC);
        torn.extend_from_slice(&99u64.to_le_bytes());
        torn.push(WAL_OP_PUT_BLOB);
        torn.extend_from_slice(&500u32.to_le_bytes()); // declares 500 bytes, only 6 follow!
        torn.extend_from_slice(&0xDEADBEEFu32.to_le_bytes());
        torn.extend_from_slice(b"halfwr");

        let mut recovered = TrajectEdgeDb::new();
        let rep_torn = recovered.apply_wal_bytes(&torn).unwrap();
        assert_eq!(rep_torn.frames_replayed, 13);
        assert_eq!(rep_torn.valid_bytes, wal_bytes.len());
        assert_eq!(rep_torn.truncated_tail_bytes, torn.len() - wal_bytes.len());
        assert_eq!(recovered.stats().spans, 3);

        // 3. Bit-flip corruption in trailing frame payload -> stops cleanly BEFORE corrupt frame!
        let mut bitflip = wal_bytes.clone();
        let last_idx = bitflip.len() - 1;
        bitflip[last_idx] ^= 0x80;
        let mut recovered2 = TrajectEdgeDb::new();
        let rep_flip = recovered2.apply_wal_bytes(&bitflip).unwrap();
        assert_eq!(rep_flip.frames_replayed, 12); // first 12 committed frames 100% preserved!
        assert!(rep_flip.truncated_tail_bytes > 0);
        assert_eq!(recovered2.stats().spans, 3);
        assert!(recovered2.get_sensor_frames(Some("ep-1"), None).unwrap().is_empty());

        // 4. Checkpoint clears in-memory WAL buffer cleanly
        let ck = src.checkpoint().unwrap();
        assert!(ck.snapshot_bytes > 14);
        assert_eq!(ck.wal_frames_cleared, 13);
        assert_eq!(ck.total_checkpoints, 1);
        assert!(src.export_wal_bytes().is_empty());
        assert_eq!(src.wal_stats().frames_since_checkpoint, 0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_persistent_wal_file_crash_recovery_and_auto_checkpoint() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_edge_wal_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let db_path = dir.join("robot.tedge");
        let wal_path = TrajectEdgeDb::wal_path_for(&db_path);

        // Phase 1: open persistent, append 5 turns WITHOUT checkpointing (simulate hard crash!)
        let mut convo = vec![("system".to_string(), "Persistent robotics WAL test.".to_string())];
        let last_head;
        {
            let mut db = TrajectEdgeDb::open_persistent(&db_path).unwrap();
            db.set_wal_sync(true);
            let mut h = String::new();
            for t in 1..=5 {
                convo.push(("user".into(), format!("turn {t} command")));
                h = db
                    .ingest_messages("tr-persist", &convo, EdgeSpanMeta::default())
                    .head_hash;
            }
            last_head = h;
            assert!(fs::metadata(&wal_path).unwrap().len() > 21);
        }

        // Simulate power-loss torn tail by appending 11 garbage bytes directly to `.tedge.wal`
        {
            let mut f = fs::OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(b"TDWF\x01\x02\x03junk").unwrap();
            f.sync_all().unwrap();
        }
        let corrupted_wal_len = fs::metadata(&wal_path).unwrap().len();

        // Phase 2: Reopen -> MUST recover all 5 committed frames AND truncate torn tail on disk!
        {
            let mut reopened = TrajectEdgeDb::open_persistent(&db_path).unwrap();
            let ws = reopened.wal_stats();
            assert_eq!(ws.recovered_frames, 5);
            assert_eq!(ws.truncated_tail_bytes, 11);
            assert_eq!(
                fs::metadata(&wal_path).unwrap().len(),
                corrupted_wal_len - 11
            );
            assert_eq!(reopened.stats().spans, 5);
            assert_eq!(reopened.reconstruct_conversation(&last_head).unwrap(), convo);

            // Checkpoint compacts into `.tedge` and truncates `.tedge.wal` to 0 bytes!
            let ck = reopened.checkpoint().unwrap();
            assert!(ck.snapshot_bytes > 14);
            assert_eq!(ck.wal_frames_cleared, 5);
            assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);

            // Auto-checkpoint when threshold is exceeded (tiny 256-byte threshold with high-entropy payload)
            reopened.set_wal_checkpoint_threshold(256);
            let mut entropy = Vec::with_capacity(1024);
            let mut rng = 0xDEAD_BEEF_CAFE_BABEu64;
            for _ in 0..1024 {
                rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                entropy.push((rng >> 56) as u8);
            }
            reopened.put_blob(&entropy);
            assert!(reopened.wal_stats().total_checkpoints >= 2);
            assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);
        }

        // Phase 3: Clean reopen from compacted `.tedge` verifies everything survived
        {
            let final_db = TrajectEdgeDb::open_persistent(&db_path).unwrap();
            assert_eq!(final_db.stats().spans, 5);
            assert_eq!(final_db.stats().blobs, convo.len() + 1);
            assert_eq!(final_db.reconstruct_conversation(&last_head).unwrap(), convo);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merkle_delta_sync_bandwidth_savings_lww_and_tamper_rejection() {
        let mut edge = TrajectEdgeDb::new();
        let mut remote = TrajectEdgeDb::new();

        let sys = "You are a deeply contextual edge coding & telemetry assistant with a large system specification. ".repeat(25);
        let mut convo = vec![("system".to_string(), sys)];
        let mut last_head = String::new();
        for t in 1..=25 {
            convo.push(("user".into(), format!("Turn {t}: inspect module #{t} and run diagnostics.")));
            convo.push(("assistant".into(), format!("Turn {t}: diagnostics green, latency nominal.")));
            last_head = edge
                .ingest_messages(
                    "tr-sync",
                    &convo,
                    EdgeSpanMeta {
                        model: Some("edge-4b".into()),
                        timestamp_ms: t as u64 * 1000,
                        ..Default::default()
                    },
                )
                .head_hash;
        }
        edge.remember("mem-1", "alice", "Alice prefers Rust", None, 1000, 0.8)
            .unwrap();
        edge.remember("mem-2", "alice", "Alice works on robotics", None, 1100, 0.9)
            .unwrap();
        edge.add_memory_edge("mem-1", "paired_with", "mem-2");

        // Initial full sync (edge -> remote)
        let r_manifest_0 = remote.sync_manifest();
        let known_0: HashSet<String> = r_manifest_0.chunk_hashes.into_iter().collect();
        let delta_0 = edge.build_sync_delta(&known_0, 0);
        let apply_0 = remote.apply_sync_delta(&delta_0).unwrap();
        assert_eq!(apply_0.spans_inserted, 25);
        assert_eq!(apply_0.memories_inserted, 2);
        assert_eq!(apply_0.edges_inserted, 1);
        assert_eq!(remote.reconstruct_conversation(&last_head).unwrap(), convo);

        // Re-applying same delta is 100% idempotent
        let apply_dup = remote.apply_sync_delta(&delta_0).unwrap();
        assert_eq!(apply_dup.spans_inserted, 0);
        assert_eq!(apply_dup.spans_skipped, 25);
        assert_eq!(apply_dup.chunks_inserted, 0);

        // Incremental sync after 1 more turn (turn 26) + memory LWW invalidation!
        convo.push(("user".into(), "Turn 26: final pre-flight checklist.".into()));
        convo.push(("assistant".into(), "Turn 26: all systems ready for launch.".into()));
        let head_26 = edge
            .ingest_messages(
                "tr-sync",
                &convo,
                EdgeSpanMeta {
                    model: Some("edge-4b".into()),
                    timestamp_ms: 26_000,
                    ..Default::default()
                },
            )
            .head_hash;
        edge.invalidate_memory("mem-1", 26_000);

        let r_manifest_1 = remote.sync_manifest();
        let known_1: HashSet<String> = r_manifest_1.chunk_hashes.into_iter().collect();
        let delta_1 = edge.build_sync_delta(&known_1, 25);
        let delta_json_bytes = delta_1.to_json().to_canonical_string().len();
        let full_ndjson_bytes = edge.export_spans_ndjson().len();
        let reduction = 1.0 - (delta_json_bytes as f64 / full_ndjson_bytes as f64);
        assert!(
            reduction > 0.90,
            "expected >90% bandwidth reduction on incremental Merkle sync, got {:.2}% (delta={} B vs ndjson={} B)",
            reduction * 100.0,
            delta_json_bytes,
            full_ndjson_bytes
        );
        assert_eq!(delta_1.chunks.len(), 2); // ONLY the 2 brand-new turn chunks!
        assert_eq!(delta_1.spans.len(), 1);

        // Roundtrip delta through JSON (exact wire path!) and apply to remote
        let wire_json = delta_1.to_json();
        let parsed_delta = EdgeSyncDelta::from_json(&wire_json).unwrap();
        let apply_1 = remote.apply_sync_delta(&parsed_delta).unwrap();
        assert_eq!(apply_1.chunks_inserted, 2);
        assert_eq!(apply_1.spans_inserted, 1);
        assert_eq!(apply_1.memories_updated, 1);
        assert_eq!(remote.reconstruct_conversation(&head_26).unwrap(), convo);
        // LWW invalidation propagated: mem-1 is no longer active!
        assert_eq!(remote.recall_memory("alice", "Rust", None, None, 5).len(), 0);
        assert_eq!(remote.recall_memory("alice", "Rust", None, Some(1500), 5).len(), 1);

        // Tamper rejection: corrupt a single chunk's payload -> MUST reject with ERR_CORRUPTION and ZERO mutation!
        let mut tampered = parsed_delta.clone();
        tampered.chunks[0].lz4_bytes = lz4::compress(&vec![b'X'; tampered.chunks[0].raw_len as usize]);
        let mut victim = TrajectEdgeDb::new();
        let err = victim.apply_sync_delta(&tampered).unwrap_err();
        assert_eq!(err.error_code(), "ERR_CORRUPTION");
        assert_eq!(victim.stats().spans, 0);
        assert_eq!(victim.stats().blobs, 0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_checkpoint_crash_between_rename_and_wal_truncate_is_idempotent() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_edge_ckpt_crash_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let db_path = dir.join("crash.tedge");
        let wal_path = TrajectEdgeDb::wal_path_for(&db_path);

        let before_stats;
        let before_dedup;
        let before_kv;
        let pre_truncate_wal;
        {
            let mut db = TrajectEdgeDb::open_persistent(&db_path).unwrap();
            let convo = vec![
                ("system".to_string(), "Crash recovery system prompt.".to_string()),
                ("user".to_string(), "Record telemetry and sensor data.".to_string()),
            ];
            db.ingest_messages(
                "tr-crash",
                &convo,
                EdgeSpanMeta {
                    span_id: Some("sp-crash-1".into()),
                    timestamp_ms: 1000,
                    ..Default::default()
                },
            );
            db.ingest_span(EdgeSpan {
                span_id: "sp-crash-2".into(),
                trace_id: "tr-crash".into(),
                name: "tool.step".into(),
                kind: "tool".into(),
                timestamp_ms: 1100,
                ..Default::default()
            })
            .unwrap();
            let _ = db.put_blob(b"repeated-blob-refcount-check");
            let _ = db.put_blob(b"repeated-blob-refcount-check");
            let frame = vec![0x42u8; 512];
            let _ = db.put_frame(&frame, None, 16, 8, "rgba8").unwrap();
            let _ = db.put_frame(&frame, None, 16, 8, "rgba8").unwrap();
            db.ingest_sensor_frame("ep-crash", 1000, "imu", vec![0.1, 0.2, 9.8]);
            db.ingest_sensor_frame("ep-crash", 1010, "imu", vec![0.1, 0.25, 9.8]);

            before_stats = db.stats();
            before_dedup = db.dedup_stats();
            before_kv = db.kv_cache_stats();

            // Capture `.tedge.wal` bytes right before checkpoint truncates it
            pre_truncate_wal = fs::read(&wal_path).unwrap();
            assert!(pre_truncate_wal.len() > 21);

            // Checkpoint atomically writes `.tedge` with `checkpoint_wal_seq` and truncates WAL
            let ck = db.checkpoint().unwrap();
            assert_eq!(ck.wal_frames_cleared, 8);
            assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);
        }

        // Simulate power loss AFTER `.tedge` rename and BEFORE `.tedge.wal` truncate!
        fs::write(&wal_path, &pre_truncate_wal).unwrap();

        // Reopen MUST skip all frames `<= checkpoint_wal_seq` -> ZERO duplicated spans/sensors/refcounts!
        {
            let mut reopened = TrajectEdgeDb::open_persistent(&db_path).unwrap();
            assert_eq!(reopened.wal_stats().recovered_frames, 0);
            assert_eq!(reopened.stats().spans, before_stats.spans);
            assert_eq!(reopened.stats().sensor_frames, before_stats.sensor_frames);
            assert_eq!(reopened.stats().blobs, before_stats.blobs);
            assert_eq!(reopened.stats().frames, before_stats.frames);
            assert_eq!(reopened.dedup_stats().total_chunk_refs, before_dedup.total_chunk_refs);
            assert_eq!(reopened.dedup_stats().total_string_refs, before_dedup.total_string_refs);
            assert_eq!(reopened.dedup_stats().frame_logical_bytes, before_dedup.frame_logical_bytes);
            assert_eq!(reopened.kv_cache_stats().total_conversations, before_kv.total_conversations);
            assert_eq!(reopened.kv_cache_stats().total_turns_ingested, before_kv.total_turns_ingested);
            assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);

            // Writes AFTER reopen MUST receive seq > checkpoint_wal_seq and survive uncheckpointed crash!
            reopened
                .ingest_span(EdgeSpan {
                    span_id: "sp-after-reopen".into(),
                    trace_id: "tr-crash".into(),
                    name: "post_ckpt".into(),
                    timestamp_ms: 2000,
                    ..Default::default()
                })
                .unwrap();
            reopened.ingest_sensor_frame("ep-crash", 2000, "imu", vec![0.2, 0.3, 9.8]);
        }

        let final_db = TrajectEdgeDb::open_persistent(&db_path).unwrap();
        assert_eq!(final_db.wal_stats().recovered_frames, 2);
        assert_eq!(final_db.stats().spans, before_stats.spans + 1);
        assert_eq!(final_db.stats().sensor_frames, before_stats.sensor_frames + 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_in_memory_wal_retention_v1_compat_and_span_dedup() {
        // 1. In-memory WAL retention (OPFS/WASM workflow): applying prior WAL + new writes keeps ALL frames
        let mut s1 = TrajectEdgeDb::new();
        s1.enable_wal(true);
        s1.ingest_span(EdgeSpan {
            span_id: "sp-opfs-1".into(),
            trace_id: "tr-opfs".into(),
            name: "step1".into(),
            timestamp_ms: 100,
            ..Default::default()
        })
        .unwrap();
        s1.ingest_span(EdgeSpan {
            span_id: "sp-opfs-2".into(),
            trace_id: "tr-opfs".into(),
            name: "step2".into(),
            timestamp_ms: 200,
            ..Default::default()
        })
        .unwrap();
        let wal_session1 = s1.export_wal_bytes();

        // Session 2: open fresh, replay session 1 WAL, enable WAL, write step3, export combined WAL
        let mut s2 = TrajectEdgeDb::new();
        let rep = s2.apply_wal_bytes(&wal_session1).unwrap();
        assert_eq!(rep.frames_replayed, 2);
        s2.enable_wal(true);
        s2.ingest_span(EdgeSpan {
            span_id: "sp-opfs-3".into(),
            trace_id: "tr-opfs".into(),
            name: "step3".into(),
            timestamp_ms: 300,
            ..Default::default()
        })
        .unwrap();
        let wal_combined = s2.export_wal_bytes();
        // Single TEDW\x01 header at start and ALL 3 frames preserved!
        assert!(wal_combined.starts_with(&EDGE_WAL_MAGIC));
        assert_eq!(wal_combined[4], EDGE_WAL_VERSION);
        assert_eq!(s2.wal_stats().frames_since_checkpoint, 3);

        // Session 3 replays combined WAL -> recovers ALL 3 spans!
        let mut s3 = TrajectEdgeDb::new();
        let rep3 = s3.apply_wal_bytes(&wal_combined).unwrap();
        assert_eq!(rep3.frames_replayed, 3);
        assert_eq!(s3.stats().spans, 3);

        // 2. Duplicate span_id guard in WAL replay (even when checkpoint_wal_seq == 0)
        let spans_before = s3.stats().spans;
        let _ = s3.apply_wal_bytes(&wal_session1).unwrap();
        assert_eq!(s3.stats().spans, spans_before);

        // 3. Backward compatibility with v1 `.tedge` snapshots (`version == 1`, no trailing watermark)
        let v2_bytes = s1.to_bytes().unwrap();
        let v2_raw_len =
            u32::from_le_bytes([v2_bytes[6], v2_bytes[7], v2_bytes[8], v2_bytes[9]]) as usize;
        let v2_raw = lz4::decompress_bounded(&v2_bytes[14..], v2_raw_len).unwrap();
        // Strip the trailing 1-byte varint `checkpoint_wal_seq` (wal_seq=2 -> 1 byte) to synthesize a v1 payload
        let v1_raw = &v2_raw[..v2_raw.len() - 1];
        let v1_comp = lz4::compress(v1_raw);
        let mut v1_snap = Vec::with_capacity(14 + v1_comp.len());
        v1_snap.extend_from_slice(&EDGE_MAGIC);
        v1_snap.push(1u8); // version 1!
        v1_snap.push(EDGE_FLAG_LZ4);
        v1_snap.extend_from_slice(&(v1_raw.len() as u32).to_le_bytes());
        v1_snap.extend_from_slice(&crc32c(&v1_comp).to_le_bytes());
        v1_snap.extend_from_slice(&v1_comp);

        let loaded_v1 = TrajectEdgeDb::from_bytes(&v1_snap).unwrap();
        assert_eq!(loaded_v1.checkpoint_wal_seq, 0);
        assert_eq!(loaded_v1.stats().spans, 2);
    }

    #[test]
    fn test_apply_sync_delta_atomic_validation_rejects_forged_hashes_cycles_and_dedups_spans() {
        let mut src = TrajectEdgeDb::new();
        let convo = vec![
            ("system".to_string(), "Verified Merkle prompt root.".to_string()),
            ("user".to_string(), "Check atomic sync delta validation.".to_string()),
        ];
        src.ingest_messages(
            "tr-atomic",
            &convo,
            EdgeSpanMeta {
                span_id: Some("sp-valid-1".into()),
                timestamp_ms: 1000,
                ..Default::default()
            },
        );
        src.remember("m-valid", "alice", "Valid memory", Some(vec![1.0, 0.0]), 1000, 0.8)
            .unwrap();
        let valid_delta = src.build_sync_delta(&HashSet::new(), 0);

        // 1. Forged blob hash -> MUST reject with ERR_CORRUPTION and ZERO state mutation!
        let mut forged_blob = valid_delta.clone();
        forged_blob.blobs[0].hash = hex_encode(&blake3::hash(b"completely-different-forged-blob"));
        let mut v1 = TrajectEdgeDb::new();
        let err = v1.apply_sync_delta(&forged_blob).unwrap_err();
        assert_eq!(err.error_code(), "ERR_CORRUPTION");
        assert_eq!(v1.stats().spans, 0);
        assert_eq!(v1.stats().blobs, 0);
        assert_eq!(v1.stats().merkle_nodes, 0);
        assert_eq!(v1.dedup_stats().unique_chunks, 0);

        // 2. Forged Merkle node hash -> MUST reject with ERR_CORRUPTION and ZERO state mutation!
        let mut forged_node = valid_delta.clone();
        forged_node.merkle_nodes[0].hash = hex_encode(&blake3::hash(b"forged-merkle-node"));
        // Update child parent to point to forged root so it passes parent-existence and hits hash check!
        if forged_node.merkle_nodes.len() > 1 {
            forged_node.merkle_nodes[1].parent = Some(forged_node.merkle_nodes[0].hash.clone());
        }
        let mut v2 = TrajectEdgeDb::new();
        let err2 = v2.apply_sync_delta(&forged_node).unwrap_err();
        assert_eq!(err2.error_code(), "ERR_CORRUPTION");
        assert_eq!(v2.stats().spans, 0);
        assert_eq!(v2.stats().merkle_nodes, 0);
        assert_eq!(v2.dedup_stats().unique_chunks, 0);

        // 3. Cyclic Merkle nodes (2-node cycle A -> B -> A AND self-cycle A -> A) -> MUST reject with ZERO mutation!
        let mut cyclic = valid_delta.clone();
        assert!(cyclic.merkle_nodes.len() >= 2);
        let h0 = cyclic.merkle_nodes[0].hash.clone();
        let h1 = cyclic.merkle_nodes[1].hash.clone();
        cyclic.merkle_nodes[0].parent = Some(h1);
        cyclic.merkle_nodes[1].parent = Some(h0);
        let mut v3 = TrajectEdgeDb::new();
        let err3 = v3.apply_sync_delta(&cyclic).unwrap_err();
        assert_eq!(err3.error_code(), "ERR_CORRUPTION");
        assert!(err3.to_string().contains("cycle"), "unexpected err: {err3}");
        assert_eq!(v3.stats().spans, 0);
        assert_eq!(v3.stats().merkle_nodes, 0);
        assert_eq!(v3.dedup_stats().unique_chunks, 0);

        let mut self_cyclic = valid_delta.clone();
        let root_h = self_cyclic.merkle_nodes[0].hash.clone();
        self_cyclic.merkle_nodes[0].parent = Some(root_h);
        let mut v3b = TrajectEdgeDb::new();
        let err3b = v3b.apply_sync_delta(&self_cyclic).unwrap_err();
        assert_eq!(err3b.error_code(), "ERR_CORRUPTION");
        assert!(err3b.to_string().contains("cycle"));
        assert_eq!(v3b.dedup_stats().unique_chunks, 0);

        // 4. Late failure (NaN memory embedding) -> 2-phase atomic rollback leaves ZERO chunks/spans!
        let mut bad_vec = valid_delta.clone();
        bad_vec.memories[0].embedding = Some(vec![f32::NAN, 1.0]);
        let mut v4 = TrajectEdgeDb::new();
        let err4 = v4.apply_sync_delta(&bad_vec).unwrap_err();
        assert_eq!(err4.error_code(), "ERR_INVALID_ARGUMENT");
        assert_eq!(v4.stats().spans, 0);
        assert_eq!(v4.stats().memories, 0);
        assert_eq!(v4.dedup_stats().unique_chunks, 0);

        // 5. Duplicate `span_id` within ONE delta -> deduplicated cleanly!
        let mut dup_span_delta = valid_delta.clone();
        let dup_copy = dup_span_delta.spans[0].clone();
        dup_span_delta.spans.push(dup_copy);
        let mut v5 = TrajectEdgeDb::new();
        let apply_dup = v5.apply_sync_delta(&dup_span_delta).unwrap();
        assert_eq!(apply_dup.spans_inserted, 1);
        assert_eq!(apply_dup.spans_skipped, 1);
        assert_eq!(v5.stats().spans, 1);

        // 6. `EdgeSyncDelta::from_json` enforces `MAX_STORED_CHUNK_RAW_BYTES` & `u32::try_from` BEFORE decoding!
        let mut bad_chunk_obj = BTreeMap::new();
        bad_chunk_obj.insert("hash".into(), JsonValue::String(hex_encode(&[0u8; 32])));
        bad_chunk_obj.insert("lz4_b64".into(), JsonValue::String("AAAA".into()));
        bad_chunk_obj.insert(
            "raw_len".into(),
            JsonValue::Int((MAX_STORED_CHUNK_RAW_BYTES as i64) + 1),
        );
        let mut delta_obj = BTreeMap::new();
        delta_obj.insert(
            "chunks".into(),
            JsonValue::Array(vec![JsonValue::Object(bad_chunk_obj)]),
        );
        let err_cap = EdgeSyncDelta::from_json(&JsonValue::Object(delta_obj)).unwrap_err();
        assert_eq!(err_cap.error_code(), "ERR_PAYLOAD_TOO_LARGE");

        let mut u32_overflow_obj = BTreeMap::new();
        u32_overflow_obj.insert("hash".into(), JsonValue::String(hex_encode(&[0u8; 32])));
        u32_overflow_obj.insert("lz4_b64".into(), JsonValue::String("AAAA".into()));
        u32_overflow_obj.insert("raw_len".into(), JsonValue::Int((u32::MAX as i64) + 1));
        let mut delta_obj2 = BTreeMap::new();
        delta_obj2.insert(
            "chunks".into(),
            JsonValue::Array(vec![JsonValue::Object(u32_overflow_obj)]),
        );
        let err_u32 = EdgeSyncDelta::from_json(&JsonValue::Object(delta_obj2)).unwrap_err();
        assert_eq!(err_u32.error_code(), "ERR_PAYLOAD_TOO_LARGE");
    }

    #[test]
    fn test_wal_crc_verified_replay_error_never_truncates_and_io_error_surfaces() {
        // 1. Build a valid WAL frame followed by a CRC32C-VERIFIED frame with unknown op_tag = 99
        let mut src = TrajectEdgeDb::new();
        src.enable_wal(true);
        src.ingest_span(EdgeSpan {
            span_id: "sp-ok".into(),
            trace_id: "tr-p16".into(),
            name: "ok".into(),
            timestamp_ms: 100,
            ..Default::default()
        })
        .unwrap();
        let mut wal_with_bad_verified_frame = src.export_wal_bytes();

        let bad_payload = b"corrupt-inner-op-payload";
        let mut hdr = [0u8; EDGE_WAL_FRAME_HEADER_BYTES];
        hdr[0..4].copy_from_slice(&EDGE_WAL_FRAME_MAGIC);
        hdr[4..12].copy_from_slice(&2u64.to_le_bytes());
        hdr[12] = 99u8; // unknown op_tag, but VALID magic, bounds, and CRC32C!
        hdr[13..17].copy_from_slice(&(bad_payload.len() as u32).to_le_bytes());
        let crc = crc32c_append(crc32c(&hdr[4..17]), bad_payload);
        hdr[17..21].copy_from_slice(&crc.to_le_bytes());
        wal_with_bad_verified_frame.extend_from_slice(&hdr);
        wal_with_bad_verified_frame.extend_from_slice(bad_payload);

        // In-memory `apply_wal_bytes` MUST return Err (NOT classify as torn tail)!
        let mut dst = TrajectEdgeDb::new();
        let err = dst.apply_wal_bytes(&wal_with_bad_verified_frame).unwrap_err();
        assert_eq!(err.error_code(), "ERR_CORRUPTION");
        assert_eq!(dst.wal_stats().truncated_tail_bytes, 0);

        // On native: `open_persistent` MUST return Err and NEVER truncate `.tedge.wal` on disk!
        #[cfg(not(target_arch = "wasm32"))]
        {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_edge_p16_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            let db_path = dir.join("p16.tedge");
            let wal_path = TrajectEdgeDb::wal_path_for(&db_path);
            {
                let _db = TrajectEdgeDb::open_persistent(&db_path).unwrap();
            }
            fs::write(&wal_path, &wal_with_bad_verified_frame).unwrap();
            let orig_len = fs::metadata(&wal_path).unwrap().len();

            let open_err = TrajectEdgeDb::open_persistent(&db_path).unwrap_err();
            assert_eq!(open_err.error_code(), "ERR_CORRUPTION");
            assert_eq!(
                fs::metadata(&wal_path).unwrap().len(),
                orig_len,
                "CRC-verified failed frame MUST NOT cause .tedge.wal truncation!"
            );
            let _ = fs::remove_dir_all(&dir);
        }

        // 2. `append_wal_frame` failure surfaces cleanly on BOTH fallible APIs and infallible APIs!
        let mut err_db = TrajectEdgeDb::new();
        err_db.enable_wal(true);
        assert!(err_db.wal_stats().last_error.is_none());

        // Trigger deterministic WAL append failure via sequence overflow
        err_db.wal_seq = u64::MAX;
        let _ = err_db.put_blob(b"blob-triggers-wal-error");
        let last_err = err_db.wal_stats().last_error;
        assert!(
            last_err.as_deref().is_some_and(|s| s.contains("overflow")),
            "infallible put_blob must surface WAL error in wal_stats().last_error, got {last_err:?}"
        );
        assert!(err_db.wal_stats().to_json().get("last_error").is_some());

        // Fallible API propagates Err directly!
        let span_err = err_db.ingest_span(EdgeSpan {
            span_id: "sp-err".into(),
            trace_id: "tr-err".into(),
            name: "err".into(),
            ..Default::default()
        });
        assert!(span_err.is_err());

        // Successful checkpoint clears `last_error`
        err_db.wal_seq = 10;
        err_db.checkpoint().unwrap();
        assert!(err_db.wal_stats().last_error.is_none());
    }
}
