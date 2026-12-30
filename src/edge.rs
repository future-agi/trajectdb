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

mod sync_page;

#[cfg(test)]
thread_local! {
    // Calls of `TrajectEdgeDb::kv_cache_stats` on this thread.
    pub(crate) static KV_CACHE_STATS_CALLS: std::cell::Cell<u32> =
        const { std::cell::Cell::new(0) };
}

#[cfg(any(target_arch = "wasm32", test))]
mod pool_map;
#[cfg(target_arch = "wasm32")]
use pool_map::PoolMap;
#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashMap as PoolMap;

/// Set of 32-byte hashes backed by `HashMap<[u8; 32], usize>` so WASM shares a single
/// hashbrown table monomorphization across pools, indexes, and sets.
#[derive(Debug, Clone, Default)]
pub(crate) struct Hash32Set(HashMap<[u8; 32], usize>);

impl Hash32Set {
    #[inline]
    pub(crate) fn new() -> Self {
        Self(HashMap::new())
    }

    #[inline]
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self(HashMap::with_capacity(cap))
    }

    #[inline]
    pub(crate) fn insert(&mut self, k: [u8; 32]) -> bool {
        self.0.insert(k, 0).is_none()
    }

    #[inline]
    pub(crate) fn contains(&self, k: &[u8; 32]) -> bool {
        self.0.contains_key(k)
    }

    #[inline]
    pub(crate) fn remove(&mut self, k: &[u8; 32]) -> bool {
        self.0.remove(k).is_some()
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    pub(crate) fn keys(&self) -> std::collections::hash_map::Keys<'_, [u8; 32], usize> {
        self.0.keys()
    }

    #[inline]
    pub(crate) fn extend_from(&mut self, other: Self) {
        for (k, _) in other.0 {
            self.insert(k);
        }
    }

    #[inline]
    pub(crate) fn drain_into(&mut self, dst: &mut Self) {
        for (k, _) in self.0.drain() {
            dst.insert(k);
        }
    }
}
#[cfg(not(target_arch = "wasm32"))]
trait PoolMapExt<K, V> {
    fn get_or_insert_default(&mut self, key: K) -> &mut V
    where
        V: Default;
    fn sorted_keys(&self) -> Vec<&K>
    where
        K: Ord;
}
#[cfg(not(target_arch = "wasm32"))]
impl<K: Eq + std::hash::Hash, V> PoolMapExt<K, V> for HashMap<K, V> {
    fn get_or_insert_default(&mut self, key: K) -> &mut V
    where
        V: Default,
    {
        self.entry(key).or_default()
    }
    fn sorted_keys(&self) -> Vec<&K>
    where
        K: Ord,
    {
        let mut keys: Vec<&K> = self.keys().collect();
        heapsort_ord(&mut keys);
        keys
    }
}
#[cfg(not(target_arch = "wasm32"))]
trait PoolMapStrExt {
    fn sorted_str_keys(&self) -> Vec<&str>;
}
#[cfg(not(target_arch = "wasm32"))]
impl<V> PoolMapStrExt for HashMap<String, V> {
    fn sorted_str_keys(&self) -> Vec<&str> {
        let mut keys: Vec<&str> = self.keys().map(String::as_str).collect();
        heapsort_ord(&mut keys);
        keys
    }
}

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
#[cfg(not(target_arch = "wasm32"))]
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codec::base64::{
    base64_decode, base64_decode_bounded, base64_encode, hex_decode, hex_encode,
};
use crate::codec::json::{self, JsonValue};
use crate::codec::lz4;
use crate::codec::varint;
use crate::crypto::blake3::{self, Blake3Hasher};
use crate::crypto::crc32c::{crc32c, crc32c_append};
#[cfg(not(target_arch = "wasm32"))]
use crate::crypto::proofs::{HybridPqSignature, HybridPqVerifyingKey};
use crate::crypto::xchacha20;
use crate::edge_compaction::{
    EdgeCompactionLedger, EdgeCompactionRecord, EdgeRehydrateMode, EdgeTurn, EDGE_MAX_LEDGER_BYTES,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::edge_flight_recorder::{PolicyAuthMode, MIN_FLEET_SIGNING_KEY_BYTES};
use crate::edge_flight_recorder::{
    EdgeEncryptionKey as FlightEncryptionKey, EdgeFlightRecorder, EnqueueStatus,
    FlightRecorderConfig, FrameModality, FrozenClip, PolicyDeploymentSummary,
    RecorderFrame, ThresholdOp, TriggerCondition, TriggerEvent, TriggerPolicy, TriggerRule,
    MAX_CLIP_BUNDLE_BYTES, MAX_FRAME_METRICS, MAX_IDENTIFIER_BYTES, MAX_POLICY_RULES,
    MAX_TRIGGER_CONDITION_DEPTH,
};
use crate::error::{DbError, Result};

/// `.tedge` file magic bytes (`TEDG`).
pub const EDGE_MAGIC: [u8; 4] = *b"TEDG";
/// Encrypted `.tedge` envelope magic bytes (`TEDE`).
pub const EDGE_ENCRYPTED_MAGIC: [u8; 4] = *b"TEDE";
/// Encrypted `.tedge` envelope format version.
pub const EDGE_ENCRYPTED_VERSION: u16 = 1;
/// Encrypted `.tedge` envelope header size: magic(4) + version(2) + flags(2) + nonce(24).
pub const EDGE_ENCRYPTED_HEADER_BYTES: usize = 32;
/// `TEDE` flag bit: a KDF block follows the 32-byte header, and the AEAD additional data covers
/// the header and the block. Readers from before this flag reject any non-zero flags, so it is
/// written only at edge format level 2 (see [`TrajectEdgeDb::set_edge_format_level`]).
pub const EDGE_ENCRYPTED_FLAG_KDF_BLOCK: u16 = 0x0001;
/// `TEDE` KDF block magic bytes (`TKDF`).
pub const EDGE_KDF_BLOCK_MAGIC: [u8; 4] = *b"TKDF";
/// `TEDE` KDF block format version.
pub const EDGE_KDF_BLOCK_VERSION: u8 = 1;
/// Fixed part of a KDF block: magic(4) + version(1) + kdf_id(1) + salt_len(1) + reserved(1) +
/// rounds(4, u32 LE). The salt follows.
pub const EDGE_KDF_BLOCK_FIXED_BYTES: usize = 12;
/// KDF id 1: PBKDF2-HMAC-SHA256.
pub const EDGE_KDF_ID_PBKDF2_SHA256: u8 = 1;
/// Longest salt a KDF block carries.
pub const EDGE_KDF_MAX_SALT_LEN: usize = 32;
/// Highest PBKDF2 round count a KDF block may name. Readers check it before deriving a key, so
/// a crafted file cannot make them run an unbounded number of rounds.
pub const EDGE_KDF_MAX_ROUNDS: u32 = 10_000_000;
/// Default edge format level: snapshots use the layout that earlier releases read.
pub const EDGE_FORMAT_LEVEL_DEFAULT: u8 = 1;
/// Edge format level that also writes a KDF block into passphrase-encrypted snapshots.
pub const EDGE_FORMAT_LEVEL_KDF_BLOCK: u8 = 2;
/// Edge format level that also writes plaintext WAL pairing metadata (field 15) into snapshots
/// and pairs plaintext WAL streams with `TEDW\x02` + `TDWP`.
pub const EDGE_FORMAT_LEVEL_WAL_PAIRING: u8 = 2;
/// `.tedge` binary format version (v2 persists `checkpoint_wal_seq` watermark; v1 still readable).
pub const EDGE_VERSION: u8 = 2;
/// Flag bit indicating LZ4-compressed canonical payload.
pub const EDGE_FLAG_LZ4: u8 = 0x01;
/// Hard safety cap against zip-bomb snapshots (256 MiB).
pub const MAX_EDGE_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
/// `.tedge.wal` stream/file magic bytes (`TEDW`).
pub const EDGE_WAL_MAGIC: [u8; 4] = *b"TEDW";
/// Legacy unpaired `.tedge.wal` binary format version.
pub const EDGE_WAL_VERSION: u8 = 1;
/// Paired plaintext `.tedge.wal` binary format version carrying a `TDWP` pairing header.
/// Older readers reject version 2 instead of treating `TDWP` as a torn tail and truncating.
pub const EDGE_WAL_VERSION_PAIRED: u8 = 2;
/// Per-frame micro-WAL magic bytes (`TDWF`).
pub const EDGE_WAL_FRAME_MAGIC: [u8; 4] = *b"TDWF";
/// Fixed micro-WAL frame header size: magic(4) + seq(8) + op_tag(1) + payload_len(4) + crc32c(4).
pub const EDGE_WAL_FRAME_HEADER_BYTES: usize = 21;
/// Plaintext micro-WAL snapshot-pairing header magic (`TDWP`), written right after `TEDW\x02`.
pub const EDGE_WAL_PAIR_MAGIC: [u8; 4] = *b"TDWP";
/// Plaintext micro-WAL snapshot-pairing header version.
pub const EDGE_WAL_PAIR_VERSION: u8 = 1;
/// Fixed plaintext `TDWP` pairing header size:
/// magic(4) + version(1) + flags(1) + db_id(8) + base_epoch(8) + base_ckpt_seq(8) + base_digest(16) + crc32c(4).
pub const EDGE_WAL_PAIR_HEADER_BYTES: usize = 50;
/// Encrypted per-frame micro-WAL magic bytes (`TEWE`).
pub const EDGE_WAL_ENC_FRAME_MAGIC: [u8; 4] = *b"TEWE";
/// Encrypted micro-WAL frame format version.
pub const EDGE_WAL_ENC_VERSION: u16 = 1;
/// Flag bit on `TEWE` v1 encrypted WAL frames binding `wal_encryption_epoch` into AEAD AAD.
pub const EDGE_WAL_ENC_FLAG_EPOCH_BOUND: u16 = 0x0001;
/// Fixed encrypted micro-WAL frame header size: magic(4) + version(2) + flags(2) + seq(8) + nonce(24) + ct_len(4).
pub const EDGE_WAL_ENC_FRAME_HEADER_BYTES: usize = 44;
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
const WAL_OP_COMPACTION_TURN: u8 = 10;
const WAL_OP_COMPACTION_EDGE: u8 = 11;
const WAL_OP_COMPACTION_HEAD: u8 = 12;
const WAL_OP_COMPACTION_DELTA: u8 = 13;
/// One Merkle node inserted by a peer sync delta. A later prefix-only
/// `ingest_messages`/`ingest_span` frame may name it, so it must replay by itself.
/// A reader without this tag refuses the WAL; checkpoint before downgrading.
const WAL_OP_SYNC_MERKLE_NODE: u8 = 14;
#[cfg(not(target_arch = "wasm32"))]
const WAL_OP_FLIGHT_POLICY: u8 = 15;
#[cfg(not(target_arch = "wasm32"))]
const WAL_OP_FLIGHT_ENQUEUE: u8 = 16;
#[cfg(not(target_arch = "wasm32"))]
const WAL_OP_FLIGHT_ACK: u8 = 17;
#[cfg(not(target_arch = "wasm32"))]
const WAL_OP_FLIGHT_NACK: u8 = 18;
const WAL_OP_COMPACTION_SUMMARY: u8 = 19;
const MAX_SYNC_DELTA_ITEMS: usize = 100_000;
const PROLLY_MIN_ENTRIES: usize = 4;
const PROLLY_MAX_ENTRIES: usize = 64;
const PROLLY_BOUNDARY_THRESHOLD: u16 = 4096; // 65536 / 16 (avg fanout ~16)
pub(crate) const MAX_PROLLY_REQUEST_HASHES: usize = 256;
const MAX_PROLLY_RESPONSE_ITEMS: usize = 16_384;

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
const MAX_SNAPSHOT_SENSOR_SAMPLES: usize = 64 * 1024 * 1024;
const RRF_K: f64 = 60.0;

/// Deterministic 256-entry 64-bit Gear hash table (SplitMix64, lazily initialized to avoid
/// embedding 2 KiB of incompressible random bytes in WASM `.rodata`).
fn gear_table() -> &'static [u64; 256] {
    static TABLE: std::sync::OnceLock<[u64; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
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
    })
}

/// Pure-Rust Gear-hash FastCDC rolling chunker.
/// Returns slice views over `data` with content-defined boundaries (`2 KiB..8 KiB` for `>= 4 KiB`).
pub fn fastcdc_chunk(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    if data.len() < FASTCDC_THRESHOLD {
        return vec![data];
    }
    let table = gear_table();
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
            fp = (fp << 1).wrapping_add(table[slice[i] as usize]);
            if (fp & FASTCDC_MASK_S) == 0 {
                cut = i + 1;
                break;
            }
            i += 1;
        }
        if cut == max_len {
            while i < max_len {
                fp = (fp << 1).wrapping_add(table[slice[i] as usize]);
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
    /// Parse a metric name in any letter case. An unknown name is an error.
    pub fn parse(s: &str) -> Result<Self> {
        let t = s.trim();
        for (name, metric) in [
            ("cosine", Self::Cosine),
            ("dot", Self::Dot),
            ("ip", Self::Dot),
            ("inner_product", Self::Dot),
            ("l2", Self::L2),
            ("euclidean", Self::L2),
        ] {
            if t.eq_ignore_ascii_case(name) {
                return Ok(metric);
            }
        }
        Err(inv_arg(
            "unknown vector metric; use cosine, dot, ip, inner_product, l2 or euclidean",
        ))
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
    /// Frames discarded while recovering an over-budget legacy snapshot on this open.
    pub sensor_frames_trimmed_on_load: usize,
    pub kv_cache: EdgeKvCacheStats,
    pub dedup: EdgeDedupStats,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeWalStats {
    pub checkpoint_attempts: u64,
    pub effective_checkpoint_threshold_bytes: usize,
    pub snapshot_bytes_upper_bound: u64,
    pub max_store_bytes: usize,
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
    /// Parallel to span_ids and memory_ids respectively, including the record content.
    pub span_hashes: Vec<String>,
    pub memory_hashes: Vec<String>,
    pub blob_hashes: Vec<String>,
    pub edge_hashes: Vec<String>,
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
    /// Apply this page before requesting the next one with the original manifest.
    pub has_more: bool,
    /// None on completion. If has_more is true but no cursor exists, an item
    /// cannot fit a page. check_page() and apply_sync_delta report the error.
    pub next_cursor: Option<usize>,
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

/// Internal child pointer inside a content-defined BLAKE3 Prolly-Tree (`ProllySyncTree`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProllyNodeRef {
    pub max_key: String,
    pub subtree_hash: [u8; 32],
    pub item_count: u32,
}

/// Compact `< 1 KiB` root summary for initiating `O(d log N)` Prolly-Tree set reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProllySyncSummary {
    pub root_hash: [u8; 32],
    pub height: u8,
    pub total_items: u32,
    pub children: Vec<ProllyNodeRef>,
}

/// Leaf entry inside a Prolly-Tree covering all 4 sync namespaces (`chunk:`, `node:`, `span:`, `mem:`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProllyLeafEntry {
    pub key: String,
    pub version_hash: [u8; 32],
}

/// Expanded children (internal node) or leaf entries returned for a requested Prolly node hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProllyNodeDetail {
    Internal {
        hash: [u8; 32],
        level: u8,
        children: Vec<ProllyNodeRef>,
    },
    Leaf {
        hash: [u8; 32],
        entries: Vec<ProllyLeafEntry>,
    },
}

/// Result of multi-round `O(d log N)` Prolly-Tree set reconciliation between two peers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProllyDiffStats {
    pub missing_on_remote: Vec<String>,
    pub missing_on_local: Vec<String>,
    pub rounds: usize,
    pub handshake_bytes_exchanged: usize,
}

#[derive(Debug, Clone)]
enum ProllyStoredNode {
    Internal {
        level: u8,
        children: Vec<ProllyNodeRef>,
    },
    Leaf {
        entries: Vec<ProllyLeafEntry>,
    },
}

/// Deterministic, history-independent, zero-dependency BLAKE3 Prolly-Tree for `O(d log N)` sync.
#[derive(Debug, Clone)]
pub struct ProllySyncTree {
    root_hash: [u8; 32],
    height: u8,
    total_items: u32,
    top_children: Vec<ProllyNodeRef>,
    nodes: Vec<([u8; 32], ProllyStoredNode)>,
}

#[cfg(not(target_arch = "wasm32"))]
mod writer_lock;
#[cfg(not(target_arch = "wasm32"))]
use writer_lock::WriterLock;

mod capacity;
use capacity::Capacity;
#[cfg(not(target_arch = "wasm32"))]
use capacity::WAL_LIMIT;

#[cfg(not(target_arch = "wasm32"))]
struct NativeWalState {
    file: fs::File,
    snapshot: WriterLock,
    wal: WriterLock,
    // The snapshot was renamed, but its directory sync or WAL reset has not completed.
    checkpoint_pending: bool,
    // A failed WAL rollback left torn bytes that must not be followed by new frames.
    wal_poisoned: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl NativeWalState {
    fn truncate_checked(&self, expected: u64) -> Result<()> {
        check_wal_len(self.file.metadata()?.len(), expected)?;
        self.file.set_len(0)?;
        (&self.file).rewind()?;
        self.file.sync_all()?;
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn check_wal_len(actual: u64, expected: u64) -> Result<()> {
    if actual != expected {
        return Err(DbError::Storage(format!(
            "WAL length changed (expected {expected} bytes, found {actual}); refusing to checkpoint"
        )));
    }
    Ok(())
}

// ── Internal Universal Deduplication Stores ──────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct StringPool {
    strings: Vec<String>,
    lookup: HashMap<String, usize>,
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
            return id as u32;
        }
        let id = self.strings.len();
        self.stored_bytes += s.len() as u64;
        let owned = s.to_string();
        self.lookup.insert(owned.clone(), id);
        self.strings.push(owned);
        id as u32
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
    recipe_refs: u64,
    chunks: PoolMap<[u8; 32], StoredChunk>,
    blobs: PoolMap<[u8; 32], BlobRecipe>,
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

        self.recipe_refs += chunk_hashes.len() as u64;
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
            .ok_or_else(|| not_found("blob not found"))?;
        if recipe.raw_len > MAX_EDGE_SNAPSHOT_BYTES as u64 {
            return Err(too_large("blob recipe length exceeds safety limit"));
        }
        let init_cap = usize::try_from(recipe.raw_len)
            .unwrap_or(64 * 1024)
            .min(64 * 1024);
        let mut out = Vec::with_capacity(init_cap);
        for ch in &recipe.chunk_hashes {
            let chunk = self
                .chunks
                .get(ch)
                .ok_or_else(|| corrupt("missing chunk in blob"))?;
            if chunk.raw_len > MAX_STORED_CHUNK_RAW_BYTES {
                return Err(corrupt("chunk declared raw_len exceeds max"));
            }
            let raw = lz4::decompress_bounded(&chunk.compressed, chunk.raw_len as usize)?;
            if raw.len() != chunk.raw_len as usize {
                return Err(corrupt("chunk decompressed length mismatch"));
            }
            let next_len = out
                .len()
                .checked_add(raw.len())
                .ok_or_else(|| too_large("blob expansion overflowed usize"))?;
            if next_len > MAX_EDGE_SNAPSHOT_BYTES {
                return Err(too_large("blob expansion exceeds safety limit"));
            }
            out.extend_from_slice(&raw);
        }
        if out.len() as u64 != recipe.raw_len {
            return Err(corrupt("blob reconstructed length mismatch"));
        }
        Ok(out)
    }

    fn get_string(&self, blob_hash: &[u8; 32]) -> Result<String> {
        let bytes = self.get(blob_hash)?;
        String::from_utf8(bytes).map_err(|_| corrupt("blob UTF-8 decode error"))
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

/// Norm-preserving deterministic orthogonal FWHT rotation (`O(D log D)` in-place).
/// Uses exact power-of-2 butterfly blocks so `<R(x), R(y)> == <x, y>` and `||R(x)|| == ||x||`
/// for every dimension `D >= 1` with zero padding.
pub fn fwht_rotate_edge(buf: &mut [f32]) {
    let n = buf.len();
    if n <= 1 {
        return;
    }
    fn fwht_pow2(s: &mut [f32]) {
        let m = s.len();
        if m <= 1 {
            return;
        }
        let mut step = 1usize;
        while step < m {
            let stride = step << 1;
            for base in (0..m).step_by(stride) {
                for i in 0..step {
                    let a = s[base + i];
                    let b = s[base + i + step];
                    s[base + i] = a + b;
                    s[base + i + step] = a - b;
                }
            }
            step = stride;
        }
        let inv = 1.0f32 / (m as f32).sqrt();
        for x in s.iter_mut() {
            *x *= inv;
        }
    }
    fn apply_signs(s: &mut [f32], mut seed: u64) {
        for x in s.iter_mut() {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (seed ^ (seed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            if (z >> 63) != 0 {
                *x = -*x;
            }
        }
    }
    apply_signs(buf, 0x5445_4447_5242_5431);
    let mut off = 0usize;
    while off < n {
        let blk = 1usize << (usize::BITS - 1 - (n - off).leading_zeros());
        fwht_pow2(&mut buf[off..off + blk]);
        off += blk;
    }
    if !n.is_power_of_two() {
        apply_signs(buf, 0x5445_4447_5242_5432);
        let mut end = n;
        while end > 0 {
            let blk = 1usize << (usize::BITS - 1 - end.leading_zeros());
            fwht_pow2(&mut buf[end - blk..end]);
            end -= blk;
        }
    }
}

/// Compact 4-bit FWHT-rotated RaBitQ code (`dim/2` bytes/vector = 8x smaller than f32, 2x smaller than SQ8).
#[derive(Debug, Clone, Default)]
struct RabitQ4Code {
    codes: Vec<u8>,
    scale: f32,
    offset: f32,
}

impl RabitQ4Code {
    #[inline(never)]
    fn encode(vector: &[f32], norm: f32) -> Self {
        let dim = vector.len();
        let packed_len = dim.div_ceil(2);
        if dim == 0 || norm <= 0.0 || !norm.is_finite() {
            return Self {
                codes: vec![0u8; packed_len],
                scale: 0.0,
                offset: 0.0,
            };
        }
        let mut rot = vector.to_vec();
        fwht_rotate_edge(&mut rot);

        let mut min_r = f32::INFINITY;
        let mut max_r = f32::NEG_INFINITY;
        for &v in &rot {
            if v < min_r {
                min_r = v;
            }
            if v > max_r {
                max_r = v;
            }
        }
        let max_abs = min_r.abs().max(max_r.abs());
        if max_abs <= 0.0 || !max_abs.is_finite() {
            return Self {
                codes: vec![0u8; packed_len],
                scale: 0.0,
                offset: 0.0,
            };
        }

        // Evaluate full range + 3 symmetric RaBitQ clip intervals to maximize cos(r, r_hat)
        let intervals = [
            (min_r, max_r),
            (-max_abs, max_abs),
            (-max_abs * 0.85, max_abs * 0.85),
            (-max_abs * 0.72, max_abs * 0.72),
        ];
        let mut best_cos = -2.0f64;
        let mut best_scale = 0.0f32;
        let mut best_offset = 0.0f32;
        let mut best_codes = vec![0u8; packed_len];
        let mut cand_codes = vec![0u8; packed_len];
        let norm64 = norm as f64;

        for (lo, hi) in intervals {
            let range = hi - lo;
            if range <= 0.0 {
                continue;
            }
            let sc = range / 15.0;
            let inv = 1.0 / sc;
            let mut dot_rh = 0.0f64;
            let mut nh2 = 0.0f64;
            cand_codes.fill(0);
            for (i, &x) in rot.iter().enumerate() {
                let q = ((x - lo) * inv).round().clamp(0.0, 15.0) as u8;
                let xh = (lo + (q as f32) * sc) as f64;
                dot_rh += (x as f64) * xh;
                nh2 += xh * xh;
                if (i & 1) == 0 {
                    cand_codes[i >> 1] = q;
                } else {
                    cand_codes[i >> 1] |= q << 4;
                }
            }
            if nh2 > 0.0 {
                let cos_sim = dot_rh / (norm64 * nh2.sqrt());
                if cos_sim > best_cos {
                    best_cos = cos_sim;
                    // Fold unbiased RaBitQ rescaling alpha = <r, r_hat> / ||r_hat||^2 into (scale, offset)
                    let alpha = (dot_rh / nh2) as f32;
                    best_scale = alpha * sc;
                    best_offset = alpha * lo;
                    best_codes.copy_from_slice(&cand_codes);
                }
            }
        }

        Self {
            codes: best_codes,
            scale: best_scale,
            offset: best_offset,
        }
    }

    #[inline(never)]
    fn quantize_query(query: &[f32]) -> (Vec<i16>, f32, f64) {
        let mut q_rot = query.to_vec();
        fwht_rotate_edge(&mut q_rot);
        let mut q_sum = 0.0f64;
        let mut max_abs = 0.0f32;
        for &v in &q_rot {
            q_sum += v as f64;
            let a = v.abs();
            if a > max_abs {
                max_abs = a;
            }
        }
        if max_abs <= 0.0 || !max_abs.is_finite() || !q_sum.is_finite() {
            return (vec![0i16; q_rot.len()], 0.0, 0.0);
        }
        let q_scale = max_abs / 2047.0;
        let inv = 1.0 / q_scale;
        let q_i16: Vec<i16> = q_rot
            .iter()
            .map(|&v| (v * inv).round().clamp(-2047.0, 2047.0) as i16)
            .collect();
        (q_i16, q_scale, q_sum)
    }

    #[inline]
    fn dot_i16(&self, q_i16: &[i16], q_scale: f32, q_sum: f64) -> f64 {
        let pairs = q_i16.len() / 2;
        if self.codes.len() < q_i16.len().div_ceil(2) {
            return 0.0;
        }
        let mut acc = 0i64;
        for (&b, pair) in self.codes[..pairs].iter().zip(q_i16.as_chunks::<2>().0) {
            acc += ((b & 0x0F) as i64) * (pair[0] as i64)
                + ((b >> 4) as i64) * (pair[1] as i64);
        }
        if (q_i16.len() & 1) == 1 {
            acc += ((self.codes[pairs] & 0x0F) as i64) * (q_i16[q_i16.len() - 1] as i64);
        }
        let res = (self.offset as f64) * q_sum
            + (self.scale as f64) * ((acc as f64) * (q_scale as f64));
        if res.is_finite() { res } else { 0.0 }
    }
}

#[derive(Debug, Clone)]
struct StoredVector {
    dim: u32,
    norm: f32,
    min_val: f32,
    scale: f32,
    sq8: Vec<u8>,
    sign_bits: Vec<u64>,
    rabitq4: RabitQ4Code,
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
        // The difference of two finite values can exceed the f32 range; 1/255 of it cannot.
        let wide = range == f32::INFINITY;
        let scale = if wide {
            ((max_v as f64 - min_v as f64) / 255.0) as f32
        } else if range > 0.0 {
            range / 255.0
        } else {
            0.0
        };
        let inv_scale = if scale > 0.0 { 1.0 / scale } else { 0.0 };

        let mut sq8 = Vec::with_capacity(vector.len());
        let mut sign_bits = vec![0u64; vector.len().div_ceil(64)];
        for (i, &v) in vector.iter().enumerate() {
            if v >= 0.0 {
                sign_bits[i >> 6] |= 1u64 << (i & 63);
            }
            let q = if wide {
                ((v as f64 - min_v as f64) / scale as f64).round().clamp(0.0, 255.0) as u8
            } else if inv_scale > 0.0 {
                ((v - min_v) * inv_scale).round().clamp(0.0, 255.0) as u8
            } else {
                0u8
            };
            sq8.push(q);
        }
        let rabitq4 = RabitQ4Code::encode(vector, norm);

        Self {
            dim,
            norm,
            min_val: min_v,
            scale,
            sq8,
            sign_bits,
            rabitq4,
            exact_f32: if store_exact_f32 {
                Some(vector.to_vec())
            } else {
                None
            },
            ref_count: 1,
        }
    }

    #[inline]
    fn score_rabitq4(
        &self,
        q_i16: &[i16],
        q_scale: f32,
        q_sum: f64,
        q_norm: f64,
        metric: EdgeDistanceMetric,
    ) -> f64 {
        let est_dot = self.rabitq4.dot_i16(q_i16, q_scale, q_sum);
        let raw = match metric {
            EdgeDistanceMetric::Cosine => {
                let denom = (self.norm as f64) * q_norm;
                if denom > 0.0 {
                    (est_dot / denom).clamp(-1.0, 1.0)
                } else {
                    0.0
                }
            }
            EdgeDistanceMetric::Dot => est_dot,
            EdgeDistanceMetric::L2 => {
                let n2 = (self.norm as f64) * (self.norm as f64)
                    + q_norm * q_norm
                    - 2.0 * est_dot;
                -n2.max(0.0).sqrt()
            }
        };
        if raw.is_finite() { raw } else { f64::NEG_INFINITY }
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
        self.sq8.iter().map(|&q| decode_sq8(self.min_val, self.scale, q)).collect()
    }

    /// Score against a query with the norm `q_norm` (see [`edge_query_norm`]). `None` when the
    /// result is undefined: the cosine of an all-zero vector, or an entry that cannot be decoded.
    /// Such a vector has no rank and must not be sorted among real scores.
    fn score(&self, query: &[f32], q_norm: f64, metric: EdgeDistanceMetric) -> Option<f64> {
        let score = if let Some(ref exact) = self.exact_f32 {
            score_f32_slices(exact, self.norm, query, q_norm, metric)
        } else {
            let min_v = self.min_val as f64;
            let scale = self.scale as f64;
            let pairs = self
                .sq8
                .iter()
                .zip(query.iter())
                .map(|(&q_byte, &qv)| (min_v + (q_byte as f64) * scale, qv as f64));
            match metric {
                EdgeDistanceMetric::Cosine => {
                    let mut dot = 0.0f64;
                    let mut v_norm_sq = 0.0f64;
                    for (v, qv) in pairs {
                        dot += v * qv;
                        v_norm_sq += v * v;
                    }
                    cosine(dot, v_norm_sq.sqrt() * q_norm)
                }
                _ => dot_or_l2(pairs, metric),
            }
        };
        score.is_finite().then_some(score)
    }
}

/// Decode one SQ8 value. The f32 sum can overflow for a vector that spans more than the f32 range.
fn decode_sq8(min_val: f32, scale: f32, q: u8) -> f32 {
    let v = min_val + (q as f32) * scale;
    if v.is_finite() {
        return v;
    }
    let v = min_val as f64 + (q as f64) * (scale as f64);
    v.clamp(f32::MIN as f64, f32::MAX as f64) as f32
}

/// Norm of a query, rounded to f32 as stored norms are, unless it exceeds the f32 range.
fn edge_query_norm(q: &[f32]) -> f64 {
    let root = q.iter().map(|&x| (x as f64) * (x as f64)).sum::<f64>().sqrt();
    let rounded = root as f32;
    if rounded.is_finite() { rounded as f64 } else { root }
}

/// NaN when the cosine is undefined.
fn cosine(dot: f64, denom: f64) -> f64 {
    if denom > 0.0 && denom.is_finite() {
        (dot / denom).clamp(-1.0, 1.0)
    } else {
        f64::NAN
    }
}

fn score_f32_slices(
    v: &[f32],
    v_norm: f32,
    q: &[f32],
    q_norm: f64,
    metric: EdgeDistanceMetric,
) -> f64 {
    let pairs = v.iter().zip(q.iter()).map(|(&a, &b)| (a as f64, b as f64));
    match metric {
        EdgeDistanceMetric::Cosine => {
            let v_norm = if v_norm.is_finite() { v_norm as f64 } else { edge_query_norm(v) };
            cosine(dot_or_l2(pairs, EdgeDistanceMetric::Dot), v_norm * q_norm)
        }
        _ => dot_or_l2(pairs, metric),
    }
}

/// Negative distance for `L2`, else the dot product.
fn dot_or_l2(pairs: impl Iterator<Item = (f64, f64)>, metric: EdgeDistanceMetric) -> f64 {
    let mut sum = 0.0f64;
    if metric == EdgeDistanceMetric::L2 {
        for (a, b) in pairs {
            sum += (a - b) * (a - b);
        }
        -sum.sqrt()
    } else {
        for (a, b) in pairs {
            sum += a * b;
        }
        sum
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

#[derive(Debug, Clone, Default)]
struct VectorPool {
    vectors: PoolMap<[u8; 32], StoredVector>,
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
            if !existing.scale.is_finite() {
                // Earlier versions stored unusable codes for a vector wider than the f32 range.
                *existing = StoredVector {
                    ref_count: existing.ref_count,
                    exact_f32: existing.exact_f32.take(),
                    ..StoredVector::encode(vec, false)
                };
            }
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
}

type WalMessageTail<'a> = Option<(Option<[u8; 32]>, &'a [(String, String)])>;

/// Memory LWW order used by sync apply: `(ingested_at_ms, valid_until_ms, content_blob,
/// user_id, valid_from_ms, importance bits, embedding dim)`.
type SyncMemoryOrder<'a> = (u64, Option<u64>, [u8; 32], &'a str, u64, u32, Option<u32>);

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

#[derive(Debug, Clone, Default)]
struct SensorStateMap(HashMap<u64, (Vec<f32>, u32)>);

impl SensorStateMap {
    #[inline]
    fn key(ep: u32, md: u32) -> u64 {
        ((ep as u64) << 32) | (md as u64)
    }

    #[inline(never)]
    fn get(&self, key: u64) -> Option<(&[f32], u32)> {
        self.0.get(&key).map(|(v, c)| (v.as_slice(), *c))
    }

    #[inline(never)]
    fn insert(&mut self, key: u64, vals: Vec<f32>, count: u32) {
        self.0.insert(key, (vals, count));
    }

    #[inline(never)]
    fn remove(&mut self, key: u64) {
        self.0.remove(&key);
    }

    #[inline(never)]
    fn dec_count(&mut self, key: u64) {
        if let Some((_, c)) = self.0.get_mut(&key) {
            *c = c.saturating_sub(1);
        }
    }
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
            v_enc(run, &mut out);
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
            .ok_or_else(|| corrupt("sensor keyframe dimension overflow"))?;
        if encoded.len() != expected_len {
            return Err(corrupt("sensor keyframe length mismatch"));
        }
        let mut out = Vec::with_capacity(dim);
        for chunk in encoded.as_chunks::<4>().0 {
            let bits = u32::from_le_bytes(*chunk);
            out.push(f32::from_bits(bits));
        }
        return Ok(out);
    }
    let prev_slice = prev.ok_or_else(|| {
        corrupt("sensor delta frame missing prior stream state")
    })?;
    if prev_slice.len() != dim {
        return Err(corrupt("sensor delta dimension mismatch"));
    }
    let mut out = Vec::with_capacity(dim);
    let mut pos = 0usize;
    let mut idx = 0usize;
    while idx < dim {
        if pos >= encoded.len() {
            return Err(corrupt("truncated sensor delta stream"));
        }
        let tag = encoded[pos];
        pos += 1;
        match tag {
            0 => {
                let run_u64 = v_dec(encoded, &mut pos)?;
                if run_u64 == 0 {
                    return Err(corrupt("zero-length sensor RLE run"));
                }
                let run = usize::try_from(run_u64)
                    .map_err(|_| corrupt("sensor RLE run overflow"))?;
                if idx.checked_add(run).is_none_or(|end| end > dim) {
                    return Err(corrupt("sensor RLE run exceeds frame dim"));
                }
                for _ in 0..run {
                    out.push(prev_slice[idx]);
                    idx += 1;
                }
            }
            1 => {
                if pos >= encoded.len() {
                    return Err(corrupt("truncated sensor delta tag 1"));
                }
                let x = encoded[pos] as u32;
                pos += 1;
                out.push(f32::from_bits(prev_slice[idx].to_bits() ^ x));
                idx += 1;
            }
            2 => {
                if pos.checked_add(2).is_none_or(|end| end > encoded.len()) {
                    return Err(corrupt("truncated sensor delta tag 2"));
                }
                let x = u16::from_le_bytes([encoded[pos], encoded[pos + 1]]) as u32;
                pos += 2;
                out.push(f32::from_bits(prev_slice[idx].to_bits() ^ x));
                idx += 1;
            }
            3 => {
                if pos.checked_add(3).is_none_or(|end| end > encoded.len()) {
                    return Err(corrupt("truncated sensor delta tag 3"));
                }
                let x = u32::from_le_bytes([encoded[pos], encoded[pos + 1], encoded[pos + 2], 0]);
                pos += 3;
                out.push(f32::from_bits(prev_slice[idx].to_bits() ^ x));
                idx += 1;
            }
            4 => {
                if pos.checked_add(4).is_none_or(|end| end > encoded.len()) {
                    return Err(corrupt("truncated sensor delta tag 4"));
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
            _ => return Err(corrupt("unknown sensor delta tag")),
        }
    }
    Ok(out)
}

// ── BM25 Full-Text Index ─────────────────────────────────────────────────────────────────────────

#[derive(Debug)]
struct Bm25Doc {
    external_id: String,
    kind: &'static str,
    namespace: String,
    text_preview: String,
    // `u32::MAX` marks a superseded (inactive) document entry.
    length: u32,
}

// One posting per term and distinct field, with documents linked per field in flat
// u32 arrays. A shared tool result costs its vocabulary once, plus one link per span.
#[derive(Debug, Default)]
struct Bm25Index {
    docs: Vec<Bm25Doc>,
    key_to_doc: HashMap<String, usize>,
    field_previews: Vec<String>,
    field_lengths: Vec<u32>,
    field_head: Vec<u32>,
    link_doc: Vec<u32>,
    link_next: Vec<u32>,
    strings: Vec<u32>,
    blobs: HashMap<[u8; 32], usize>,
    unreadable_blobs: usize,
    postings: PoolMap<String, Vec<(u32, u32)>>,
    active_docs: u64,
    total_doc_len: u64,
}

#[inline(never)]
fn tokenize_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len()
            && bytes[i] < 0x80
            && !bytes[i].is_ascii_alphanumeric()
            && bytes[i] != b'_'
        {
            i += 1;
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i] >= 0x80 || bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
        {
            i += 1;
        }
        if start < i {
            let mut end = (start + 64).min(i);
            while !text.is_char_boundary(end) {
                end += 1;
            }
            out.push(text[start..end].to_ascii_lowercase());
        }
    }
    out
}

fn text_prefix(text: &str, limit: usize) -> &str {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

impl Bm25Index {
    #[inline(never)]
    fn add_field(&mut self, text: &str) -> u32 {
        let field = self.field_lengths.len() as u32;
        let mut tokens = tokenize_text(text);
        let length = tokens.len() as u32;
        heapsort_ord(&mut tokens);
        let mut i = 0;
        while i < tokens.len() {
            let mut j = i + 1;
            while j < tokens.len() && tokens[j] == tokens[i] {
                j += 1;
            }
            let tf = (j - i) as u32;
            let term = std::mem::take(&mut tokens[i]);
            self.postings.get_or_insert_default(term).push((field, tf));
            i = j;
        }
        self.field_previews.push(text_prefix(text, 256).to_owned());
        self.field_lengths.push(length);
        self.field_head.push(u32::MAX);
        field
    }

    #[inline(never)]
    fn string_field(&mut self, strings: &StringPool, id: u32) -> u32 {
        let idx = id as usize;
        if let Some(&field) = self.strings.get(idx)
            && field != u32::MAX
        {
            return field;
        }
        if self.strings.len() <= idx {
            self.strings.resize(idx + 1, u32::MAX);
        }
        let field = self.add_field(strings.resolve(id));
        self.strings[idx] = field;
        field
    }

    #[inline(never)]
    fn blob_field(&mut self, pool: &ChunkPool, hash: [u8; 32]) -> u32 {
        if let Some(&field) = self.blobs.get(&hash) {
            return field as u32;
        }
        let field = match pool.get_string(&hash) {
            Ok(text) => self.add_field(&text),
            Err(_) => {
                // Legacy records can reference binary output; cache an empty field
                // so remaining text fields stay searchable.
                self.unreadable_blobs += 1;
                self.add_field("")
            }
        };
        self.blobs.insert(hash, field as usize);
        field
    }

    #[inline(never)]
    fn index_vector(&mut self, pool: &ChunkPool, id: &str, ns: &str, text: Option<[u8; 32]>) {
        let key = concat2("vec:", id);
        if let Some(hash) = text {
            let field = self.blob_field(pool, hash);
            self.index_doc(key, id.to_owned(), "vector", ns.to_owned(), &[field]);
        } else {
            self.remove_doc(&key);
        }
    }

    #[inline(never)]
    fn index_memory(&mut self, pool: &ChunkPool, id: &str, user: &str, text: [u8; 32]) {
        let field = self.blob_field(pool, text);
        self.index_doc(
            concat2("mem:", id),
            id.to_owned(),
            "memory",
            concat2("mem:", user),
            &[field],
        );
    }

    #[inline(never)]
    fn index_span(
        &mut self,
        span: &InternalSpan,
        strings: &StringPool,
        pool: &ChunkPool,
        nodes: &PoolMap<[u8; 32], MerkleNode>,
    ) {
        let mut fields = Vec::with_capacity(6);
        fields.push(self.string_field(strings, span.name_id));
        if let Some(tid) = span.tool_name_id {
            fields.push(self.string_field(strings, tid));
        }
        let head = span
            .prompt_head_hash
            .and_then(|h| nodes.get(&h))
            .map(|node| node.content_blob);
        for h in &[span.error_blob, span.output_blob, span.tool_result_blob, head] {
            if let Some(hash) = *h {
                fields.push(self.blob_field(pool, hash));
            }
        }
        self.index_doc(
            concat2("span:", &span.span_id),
            span.span_id.clone(),
            "span",
            "spans".into(),
            &fields,
        );
    }

    fn remove_doc(&mut self, key: &str) {
        if let Some(old_id) = self.key_to_doc.remove(key) {
            let old = &mut self.docs[old_id];
            self.active_docs -= 1;
            self.total_doc_len -= old.length as u64;
            old.length = u32::MAX;
        }
    }

    #[inline(never)]
    fn index_doc(
        &mut self,
        key: String,
        external_id: String,
        kind: &'static str,
        namespace: String,
        fields: &[u32],
    ) {
        self.remove_doc(&key);
        let doc_id = self.docs.len() as u32;
        let mut length = 0;
        let mut text_preview = String::new();
        for &field in fields {
            let f_idx = field as usize;
            let link = self.link_doc.len() as u32;
            self.link_doc.push(doc_id);
            self.link_next.push(self.field_head[f_idx]);
            self.field_head[f_idx] = link;
            length += self.field_lengths[f_idx];
            if text_preview.len() < 256 {
                if !text_preview.is_empty() {
                    text_preview.push(' ');
                }
                text_preview.push_str(text_prefix(
                    &self.field_previews[f_idx],
                    256 - text_preview.len(),
                ));
            }
        }
        self.docs.push(Bm25Doc {
            external_id,
            kind,
            namespace,
            text_preview,
            length,
        });
        self.key_to_doc.insert(key, doc_id as usize);
        self.active_docs += 1;
        self.total_doc_len += length as u64;
    }

    #[inline(never)]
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
        let n = self.active_docs as f64;
        let avgdl = (self.total_doc_len as f64 / n).max(1.0);
        const K1: f64 = 1.2;
        const B: f64 = 0.75;

        let mut scores = vec![0.0f64; self.docs.len()];
        let mut touched: Vec<u32> = Vec::new();
        let mut term_counts = vec![0u32; self.docs.len()];
        let mut matching = Vec::new();
        for term in tokenize_text(query) {
            let Some(plist) = self.postings.get(term.as_str()) else {
                continue;
            };
            // Combine duplicate/repeated fields before computing document frequency.
            for &(field, tf) in plist {
                let mut link = self.field_head[field as usize];
                while link != u32::MAX {
                    let doc_id = self.link_doc[link as usize];
                    if self.docs[doc_id as usize].length != u32::MAX {
                        let count = &mut term_counts[doc_id as usize];
                        if *count == 0 {
                            matching.push(doc_id);
                        }
                        *count += tf;
                    }
                    link = self.link_next[link as usize];
                }
            }
            let df = matching.len() as f64;
            let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
            for doc_id in matching.drain(..) {
                let tf = std::mem::take(&mut term_counts[doc_id as usize]);
                let doc = &self.docs[doc_id as usize];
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
                let slot = &mut scores[doc_id as usize];
                if *slot == 0.0 {
                    touched.push(doc_id);
                }
                *slot += idf * (num / den);
            }
        }

        let mut ranked: Vec<(u32, f64)> = touched
            .into_iter()
            .map(|did| (did, scores[did as usize]))
            .collect();
        heapsort_by(&mut ranked, |a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| self.docs[a.0 as usize].external_id.cmp(&self.docs[b.0 as usize].external_id))
                .then_with(|| self.docs[a.0 as usize].kind.cmp(self.docs[b.0 as usize].kind))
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

/// Redacted, heap-boxed, volatile-zeroized 256-bit XChaCha20-Poly1305 encryption key wrapper.
/// Boxing avoids copying raw key bytes across stack frames on struct moves.
#[derive(Clone)]
struct EdgeEncryptionKey(Box<[u8; 32]>);

impl std::fmt::Debug for EdgeEncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EdgeEncryptionKey([REDACTED])")
    }
}

impl Drop for EdgeEncryptionKey {
    fn drop(&mut self) {
        xchacha20::zeroize_bytes(self.0.as_mut());
    }
}

fn tewe_epoch_aad(
    tewe_hdr: &[u8; EDGE_WAL_ENC_FRAME_HEADER_BYTES],
    epoch: u64,
) -> [u8; EDGE_WAL_ENC_FRAME_HEADER_BYTES + 8] {
    let mut aad = [0u8; EDGE_WAL_ENC_FRAME_HEADER_BYTES + 8];
    aad[..EDGE_WAL_ENC_FRAME_HEADER_BYTES].copy_from_slice(tewe_hdr);
    aad[EDGE_WAL_ENC_FRAME_HEADER_BYTES..].copy_from_slice(&epoch.to_le_bytes());
    aad
}

fn bytes_contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= haystack.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

struct StagedWalMessages {
    prefix_head: Option<[u8; 32]>,
    tail: Vec<(String, String)>,
}

enum StagedWalOp {
    IngestSpan {
        span_id: String,
        trace_id: String,
        ts: u64,
        meta: Box<EdgeSpanMeta>,
        messages: Option<StagedWalMessages>,
        prompt_head: Option<[u8; 32]>,
    },
    PutBlobRef([u8; 32]),
    PutBlobRaw(Vec<u8>),
    PutFrameRef {
        hash: [u8; 32],
        fmt: String,
    },
    PutFrameData {
        base_hash: Option<[u8; 32]>,
        data: Vec<u8>,
        width: u32,
        height: u32,
        fmt: String,
    },
    UpsertVector {
        id: String,
        namespace: String,
        vec: Vec<f32>,
        text: Option<String>,
        meta: BTreeMap<String, JsonValue>,
    },
    Remember {
        id: String,
        user_id: String,
        content: String,
        embedding: Option<Vec<f32>>,
        valid_from_ms: u64,
        ingested_at_ms: u64,
        importance: f32,
    },
    InvalidateMemory {
        id: String,
        invalid_at_ms: u64,
    },
    AddMemoryEdge {
        from_id: String,
        relation: String,
        to_id: String,
    },
    IngestSensorFrame {
        episode_id: String,
        ts: u64,
        modality: String,
        vals: Vec<f32>,
    },
    CompactionTurn {
        trace_id: String,
        tenant_id: String,
        parent_hash: Option<[u8; 32]>,
        role: String,
        content: String,
        tool_name: Option<String>,
    },
    CompactionEdge(Box<EdgeCompactionRecord>),
    CompactionSummary(Box<JsonValue>),
    CompactionHead {
        trace_id: String,
        tenant_id: String,
        head: [u8; 32],
    },
    CompactionDelta(Box<EdgeCompactionLedger>),
    SyncMerkleNode {
        hash: [u8; 32],
        parent: Option<[u8; 32]>,
        depth: u32,
        role: String,
        content: String,
        raw_len: u32,
        token_est: u32,
    },
    #[cfg(not(target_arch = "wasm32"))]
    FlightState(Vec<u8>),
    #[cfg(not(target_arch = "wasm32"))]
    FlightAck([u8; 32]),
    #[cfg(not(target_arch = "wasm32"))]
    FlightNack([u8; 32]),
}

struct StagedWalEntry {
    seq: u64,
    op: StagedWalOp,
    raw_start: usize,
    raw_end: usize,
    is_encrypted: bool,
}

/// Passphrase KDF parameters carried in a `TEDE` KDF block (edge format level 2).
///
/// None of these values is secret. The block is part of the AEAD additional data, so a changed
/// round count or salt makes decryption fail; no separate MAC is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeKdfParams {
    /// KDF id; only [`EDGE_KDF_ID_PBKDF2_SHA256`] is defined.
    pub kdf_id: u8,
    /// PBKDF2-HMAC-SHA256 round count.
    pub rounds: u32,
    /// Salt, 16 to 32 bytes.
    pub salt: Vec<u8>,
}

impl EdgeKdfParams {
    fn encode_block(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&EDGE_KDF_BLOCK_MAGIC);
        out.push(EDGE_KDF_BLOCK_VERSION);
        out.push(self.kdf_id);
        out.push(self.salt.len() as u8);
        out.push(0);
        out.extend_from_slice(&self.rounds.to_le_bytes());
        out.extend_from_slice(&self.salt);
    }

    /// Parse and bounds-check the KDF block at the start of `bytes`, returning the parameters
    /// and the block length. Runs no key derivation.
    fn parse_block(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < EDGE_KDF_BLOCK_FIXED_BYTES || bytes[0..4] != EDGE_KDF_BLOCK_MAGIC {
            return Err(corrupt("truncated or invalid .tedge KDF block"));
        }
        if bytes[4] != EDGE_KDF_BLOCK_VERSION || bytes[7] != 0 {
            return Err(corrupt("unsupported .tedge KDF block version"));
        }
        let kdf_id = bytes[5];
        if kdf_id != EDGE_KDF_ID_PBKDF2_SHA256 {
            return Err(corrupt("unsupported .tedge KDF id"));
        }
        let salt_len = usize::from(bytes[6]);
        if !(xchacha20::MIN_KDF_SALT_LEN..=EDGE_KDF_MAX_SALT_LEN).contains(&salt_len) {
            return Err(corrupt(".tedge KDF block salt length is out of bounds"));
        }
        let rounds = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if !(xchacha20::MIN_KDF_ROUNDS..=EDGE_KDF_MAX_ROUNDS).contains(&rounds) {
            return Err(corrupt(".tedge KDF block round count is out of bounds"));
        }
        let end = EDGE_KDF_BLOCK_FIXED_BYTES + salt_len;
        if bytes.len() < end {
            return Err(corrupt("truncated .tedge KDF block salt"));
        }
        let salt = bytes[EDGE_KDF_BLOCK_FIXED_BYTES..end].to_vec();
        Ok((Self { kdf_id, rounds, salt }, end))
    }
}

#[derive(Clone, Copy, Default)]
struct PlainWalPairState {
    db_id: u64,
    plain_epoch: u64,
    persist_db_id: bool,
    base_digest: [u8; 16],
    base_epoch: u64,
    base_ckpt_seq: u64,
    base_digest_set: bool,
    mid_snap_active: bool,
    self_digest: [u8; 16],
    self_digest_set: bool,
}

// ── TrajectEdgeDb Main Struct ────────────────────────────────────────────────────────────────────

/// Ultra-compact pure-Rust Local-AI database with universal content-addressed deduplication.
pub struct TrajectEdgeDb {
    capacity: Capacity,
    next_seq: u64,
    // Maximum write time observed from local updates, snapshots, replay and sync.
    memory_clock_ms: u64,
    store_exact_f32: bool,
    max_sensor_frames: usize,

    // Universal deduplication pools
    strings: StringPool,
    chunks: ChunkPool,
    vector_pool: VectorPool,

    // Merkle-DAG conversation turns & KV-cache tracking
    merkle_nodes: PoolMap<[u8; 32], MerkleNode>,
    total_conversations: u64,
    total_turns_ingested: u64,
    reused_prefix_turns: u64,
    merkle_logical_bytes: u64,
    merkle_physical_bytes: u64,
    trace_last_kv: Vec<(String, usize, f64)>,
    cache_bust_cliffs: Vec<EdgeCacheBustCliff>,

    // Primary entity stores
    spans: Vec<InternalSpan>,
    trace_spans: PoolMap<String, Vec<usize>>,
    vectors: PoolMap<String, InternalVectorDoc>,
    memories: PoolMap<String, InternalMemory>,
    memory_edges: Vec<InternalMemoryEdge>,
    memory_edge_index: Hash32Set,

    // Temporal frame-delta store
    frames: PoolMap<[u8; 32], FrameEntry>,
    frame_logical_bytes: u64,
    frame_stored_bytes: u64,

    // Bounded robotics sensor ring with lossless temporal float-XOR + RLE
    sensor_frames: VecDeque<CompressedSensorFrame>,
    sensor_frames_trimmed_on_load: usize,
    sensor_last_state: SensorStateMap,
    sensor_logical_bytes: u64,
    sensor_stored_bytes: u64,

    // Snapshot open and WAL replay do not expand stored text for search.
    // Build once on first use, then maintain it incrementally.
    bm25: OnceLock<Box<Bm25Index>>,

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
    // Blob recipes a peer sync added with no WAL record of their own. put_blob logs
    // the full bytes for these instead of a reference, until a checkpoint snapshots them.
    sync_unlogged_blobs: Hash32Set,
    #[cfg(not(target_arch = "wasm32"))]
    native_wal: Option<NativeWalState>,

    // Zero-dependency XChaCha20-Poly1305 encryption at rest (volatile-zeroized on Drop)
    encryption_key: Option<EdgeEncryptionKey>,
    wal_encryption_epoch: u64,
    wal_frame_seq: u64,
    // Plaintext `.tedge` <-> `.tedge.wal` pairing metadata (DB identity, checkpoint epoch, base digest)
    wal_pair: PlainWalPairState,
    // KDF parameters of the active passphrase key, written as a `TEDE` KDF block when
    // `edge_format_level` is at least `EDGE_FORMAT_LEVEL_KDF_BLOCK`.
    edge_kdf: Option<EdgeKdfParams>,
    edge_format_level: u8,

    // Context-Compaction Ledger & Dropped-Entity Forensics (lazy/empty until used)
    compaction_ledger: EdgeCompactionLedger,

    // Shadow-Mode Flight-Data-Recorder & Priority Upload Queue (lazy/empty until used)
    flight_recorder: EdgeFlightRecorder,
    // Some recorder state has no durable predecessor for a WAL clip reference.
    #[cfg(not(target_arch = "wasm32"))]
    recorder_dirty: bool,
}

impl std::fmt::Debug for TrajectEdgeDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrajectEdgeDb")
            .field("spans", &self.spans.len())
            .field("merkle_nodes", &self.merkle_nodes.len())
            .field("vectors", &self.vectors.len())
            .field("memories", &self.memories.len())
            .field("compaction_turns", &self.compaction_ledger.turn_count())
            .field("compaction_edges", &self.compaction_ledger.edge_count())
            .field("flight_ring_frames", &self.flight_recorder.ring_len())
            .field(
                "encryption_key",
                &self.encryption_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

impl Clone for TrajectEdgeDb {
    fn clone(&self) -> Self {
        Self {
            capacity: self.capacity.clone(),
            next_seq: self.next_seq,
            memory_clock_ms: self.memory_clock_ms,
            store_exact_f32: self.store_exact_f32,
            max_sensor_frames: self.max_sensor_frames,
            strings: self.strings.clone(),
            chunks: self.chunks.clone(),
            vector_pool: self.vector_pool.clone(),
            merkle_nodes: self.merkle_nodes.clone(),
            total_conversations: self.total_conversations,
            total_turns_ingested: self.total_turns_ingested,
            reused_prefix_turns: self.reused_prefix_turns,
            merkle_logical_bytes: self.merkle_logical_bytes,
            merkle_physical_bytes: self.merkle_physical_bytes,
            trace_last_kv: self.trace_last_kv.clone(),
            cache_bust_cliffs: self.cache_bust_cliffs.clone(),
            spans: self.spans.clone(),
            trace_spans: self.trace_spans.clone(),
            vectors: self.vectors.clone(),
            memories: self.memories.clone(),
            memory_edges: self.memory_edges.clone(),
            memory_edge_index: self.memory_edge_index.clone(),
            frames: self.frames.clone(),
            frame_logical_bytes: self.frame_logical_bytes,
            frame_stored_bytes: self.frame_stored_bytes,
            sensor_frames: self.sensor_frames.clone(),
            sensor_frames_trimmed_on_load: self.sensor_frames_trimmed_on_load,
            sensor_last_state: self.sensor_last_state.clone(),
            sensor_logical_bytes: self.sensor_logical_bytes,
            sensor_stored_bytes: self.sensor_stored_bytes,
            bm25: OnceLock::new(),
            wal_enabled: self.wal_enabled,
            wal_sync: self.wal_sync,
            wal_checkpoint_threshold_bytes: self.wal_checkpoint_threshold_bytes,
            wal_seq: self.wal_seq,
            checkpoint_wal_seq: self.checkpoint_wal_seq,
            // Only in-memory WAL contents belong to a clone. Never copy the live
            // paths or reopen the owner's descriptor on the clone's next append.
            wal_buf: self.wal_buf.clone(),
            wal_frames_since_checkpoint: if self.wal_buf.is_empty() {
                0
            } else {
                self.wal_frames_since_checkpoint
            },
            wal_bytes_since_checkpoint: self.wal_buf.len() as u64,
            wal_total_checkpoints: self.wal_total_checkpoints,
            wal_recovered_frames: self.wal_recovered_frames,
            wal_truncated_tail_bytes: self.wal_truncated_tail_bytes,
            wal_last_error: self.wal_last_error.clone(),
            wal_replaying: self.wal_replaying,
            sync_unlogged_blobs: self.sync_unlogged_blobs.clone(),
            #[cfg(not(target_arch = "wasm32"))]
            native_wal: None,
            encryption_key: self.encryption_key.clone(),
            wal_encryption_epoch: self.wal_encryption_epoch,
            wal_frame_seq: self.wal_frame_seq,
            wal_pair: self.wal_pair,
            edge_kdf: self.edge_kdf.clone(),
            edge_format_level: self.edge_format_level,
            compaction_ledger: self.compaction_ledger.clone(),
            flight_recorder: self.flight_recorder.clone(),
            #[cfg(not(target_arch = "wasm32"))]
            recorder_dirty: self.recorder_dirty,
        }
    }
}

impl Drop for TrajectEdgeDb {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.encryption_key {
            xchacha20::zeroize_bytes(key.0.as_mut());
        }
        self.encryption_key = None;
    }
}

impl Default for TrajectEdgeDb {
    fn default() -> Self {
        Self::new()
    }
}

impl TrajectEdgeDb {
    pub fn new() -> Self {
        Self {
            capacity: Capacity::default(),
            next_seq: 1,
            memory_clock_ms: 0,
            store_exact_f32: false,
            max_sensor_frames: DEFAULT_MAX_SENSOR_FRAMES,
            strings: StringPool::default(),
            chunks: ChunkPool::default(),
            vector_pool: VectorPool::default(),
            merkle_nodes: PoolMap::default(),
            total_conversations: 0,
            total_turns_ingested: 0,
            reused_prefix_turns: 0,
            merkle_logical_bytes: 0,
            merkle_physical_bytes: 0,
            trace_last_kv: Vec::new(),
            cache_bust_cliffs: Vec::new(),
            spans: Vec::new(),
            trace_spans: PoolMap::default(),
            vectors: PoolMap::default(),
            memories: PoolMap::default(),
            memory_edges: Vec::new(),
            memory_edge_index: Hash32Set::new(),
            frames: PoolMap::default(),
            frame_logical_bytes: 0,
            frame_stored_bytes: 0,
            sensor_frames: VecDeque::new(),
            sensor_frames_trimmed_on_load: 0,
            sensor_last_state: SensorStateMap::default(),
            sensor_logical_bytes: 0,
            sensor_stored_bytes: 0,
            bm25: OnceLock::new(),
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
            sync_unlogged_blobs: Hash32Set::new(),
            #[cfg(not(target_arch = "wasm32"))]
            native_wal: None,
            encryption_key: None,
            wal_encryption_epoch: 0,
            wal_frame_seq: 0,
            wal_pair: PlainWalPairState::default(),
            edge_kdf: None,
            edge_format_level: EDGE_FORMAT_LEVEL_DEFAULT,
            compaction_ledger: EdgeCompactionLedger::new(),
            #[cfg(not(target_arch = "wasm32"))]
            recorder_dirty: false,
            flight_recorder: EdgeFlightRecorder::new(FlightRecorderConfig::default())
                .unwrap_or_else(|_| unreachable!()),
        }
    }

    /// Set a 256-bit XChaCha20-Poly1305 encryption key for `.tedge` (`TEDE` v1) snapshots,
    /// `.tedge.wal` (`TEWE` v1) frames, and `TDFR` v1 flight-recorder clips.
    /// Any previous key is volatile-zeroized.
    ///
    /// When the database is backed by a native persistent file/WAL (or has uncommitted in-memory
    /// WAL frames), this rewrites the snapshot as encrypted `TEDE` and truncates the WAL before
    /// returning, so the on-disk `.tedge` and `.tedge.wal` files never become mixed
    /// plaintext/encrypted. Failures follow [`Self::rotate_encryption_key`]: an error before the
    /// new snapshot is renamed keeps the previous key (or plaintext) active; an error after the
    /// rename leaves the new key active (`is_encrypted()` is true) with durability unconfirmed.
    /// After any error, keep the new key and any previous key until a retry or reopen succeeds.
    pub fn set_encryption_key(&mut self, key: [u8; 32]) -> Result<()> {
        self.rotate_encryption_key(key)
    }

    /// Crate-internal helper to copy the active 256-bit encryption key (caller MUST volatile-zeroize).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn encryption_key_copy(&self) -> Option<[u8; 32]> {
        self.encryption_key.as_ref().map(|k| *k.0)
    }

    /// Derive and activate a 256-bit XChaCha20-Poly1305 encryption key from `(passphrase, salt)`
    /// using RFC 2898 PBKDF2-HMAC-SHA256 (`600,000` iterations).
    /// Rejects empty passphrases or salts shorter than 16 bytes.
    ///
    /// At edge format level 1 (the default) the snapshot stores no KDF parameters, so the
    /// application must keep the salt. At level 2 the salt must be at most 32 bytes, and the
    /// KDF id, round count and salt are written as a KDF block into every snapshot this key
    /// seals, so [`Self::open_with_passphrase`] needs only the passphrase.
    pub fn set_encryption_passphrase(&mut self, passphrase: &str, salt: &[u8]) -> Result<()> {
        if passphrase.is_empty() {
            return Err(inv_arg("encryption passphrase must not be empty"));
        }
        if salt.len() < xchacha20::MIN_KDF_SALT_LEN {
            return Err(inv_arg("encryption salt must be at least 16 bytes"));
        }
        let kdf = if self.edge_format_level >= EDGE_FORMAT_LEVEL_KDF_BLOCK {
            if salt.len() > EDGE_KDF_MAX_SALT_LEN {
                return Err(inv_arg(
                    "encryption salt must be at most 32 bytes at edge format level 2",
                ));
            }
            Some(EdgeKdfParams {
                kdf_id: EDGE_KDF_ID_PBKDF2_SHA256,
                rounds: xchacha20::DEFAULT_KDF_ROUNDS,
                salt: salt.to_vec(),
            })
        } else {
            None
        };
        let mut derived = xchacha20::derive_edge_key_from_passphrase(
            passphrase.as_bytes(),
            salt,
            xchacha20::DEFAULT_KDF_ROUNDS,
        );
        let res = self.rotate_encryption_key_with_kdf(derived, kdf);
        xchacha20::zeroize_bytes(&mut derived);
        res
    }

    /// Like [`Self::set_encryption_passphrase`], with a 16-byte salt taken from the platform
    /// CSPRNG (on bare `wasm32`, call `seed_edge_entropy` first; without entropy this fails).
    ///
    /// Requires edge format level 2, because only the level-2 KDF block stores the salt: a
    /// level-1 file would hold no salt, and releases that predate the block could not open it.
    pub fn set_encryption_passphrase_with_generated_salt(&mut self, passphrase: &str) -> Result<()> {
        if self.edge_format_level < EDGE_FORMAT_LEVEL_KDF_BLOCK {
            return Err(inv_arg(
                "a generated encryption salt needs edge format level 2; call set_edge_format_level(2) or pass a salt",
            ));
        }
        let random = xchacha20::generate_nonce_24_with_context(None, b"trajectdb-edge-kdf-salt-v1", 0)?;
        self.set_encryption_passphrase(passphrase, &random[..xchacha20::MIN_KDF_SALT_LEN])
    }

    /// Choose the `.tedge` format level of snapshots this handle writes.
    ///
    /// - Level 1 (the default) writes the `TEDE` layout that earlier releases read. A
    ///   passphrase-encrypted snapshot stores no KDF parameters.
    /// - Level 2 also writes a KDF block (KDF id, round count and salt, covered by the AEAD
    ///   additional data) into snapshots sealed by a passphrase key set at level 2. Releases
    ///   that predate the block refuse these files.
    ///
    /// Opening a snapshot that carries a KDF block sets level 2 on the new handle, so saving
    /// it again keeps the block.
    ///
    /// Lowering the level to 1 is refused while the active key came from a passphrase set at
    /// level 2 (or read from a KDF block): a level-1 file stores no salt, and a generated salt
    /// exists only in that block. Rotate to a raw key with [`Self::rotate_encryption_key`] (or
    /// call [`Self::clear_encryption_key`]) first, then set level 1 and, if wanted, a passphrase
    /// with a salt the application keeps.
    pub fn set_edge_format_level(&mut self, level: u8) -> Result<()> {
        if !(EDGE_FORMAT_LEVEL_DEFAULT..=EDGE_FORMAT_LEVEL_KDF_BLOCK).contains(&level) {
            return Err(inv_arg("edge format level must be 1 or 2"));
        }
        if level < EDGE_FORMAT_LEVEL_KDF_BLOCK && self.edge_kdf.is_some() {
            return Err(inv_arg(
                "cannot set edge format level 1 while the active key comes from a level-2 passphrase: level 1 stores no salt; rotate to a raw key first, then set level 1 and a passphrase with a salt you keep",
            ));
        }
        self.edge_format_level = level;
        Ok(())
    }

    /// The `.tedge` format level of snapshots this handle writes.
    pub fn edge_format_level(&self) -> u8 {
        self.edge_format_level
    }

    /// KDF parameters of the active key: set when the passphrase was applied at format level 2
    /// or read from a snapshot's KDF block. `None` for raw keys and level-1 passphrases.
    pub fn encryption_kdf_params(&self) -> Option<&EdgeKdfParams> {
        self.edge_kdf.as_ref()
    }

    /// Clear and volatile-zeroize the active encryption key (including on the flight recorder).
    pub fn clear_encryption_key(&mut self) {
        if let Some(ref mut k) = self.encryption_key {
            xchacha20::zeroize_bytes(k.0.as_mut());
        }
        self.encryption_key = None;
        self.edge_kdf = None;
        self.flight_recorder.rotate_encryption_key(None);
    }

    /// Return `true` if XChaCha20-Poly1305 encryption at rest is enabled on this database.
    pub fn is_encrypted(&self) -> bool {
        self.encryption_key.is_some()
    }

    // Returns whether this call checkpointed, which truncated and synced the WAL.
    #[cfg(not(target_arch = "wasm32"))]
    fn checkpoint_before_rotation(&mut self) -> Result<bool> {
        // Recovery can authenticate a stale epoch, but not a stale key. Drain the WAL
        // under the current key before publishing a snapshot that requires the new one.
        // Check the file itself: an append may have failed after writing some bytes.
        // An empty file with no pending checkpoint has no frames to drain, but its
        // truncation may not be durable: the pending flag lives in memory, so a truncate
        // whose fsync never completed on a handle that was then dropped or killed leaves
        // no trace on the next open.
        if let Some(nw) = &self.native_wal
            && (nw.checkpoint_pending || fs::metadata(&nw.wal.path)?.len() != 0)
        {
            self.checkpoint()?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Rotate to a new 256-bit XChaCha20-Poly1305 key, volatile-zeroizing the old key and
    /// immediately rewriting the checkpoint snapshot and truncating the WAL when file-backed
    /// (or when uncommitted in-memory WAL frames exist) so no old-key WAL frames remain.
    /// A WAL file that holds bytes, or whose last checkpoint is still pending, is first
    /// checkpointed, truncated and synced under the old key. Otherwise the WAL file is
    /// truncated and synced after the new snapshot, even when it is already empty.
    /// On error before the new snapshot is renamed, the old key stays active. An error
    /// after rename leaves the new key active but durability unconfirmed. Keep both keys
    /// until a successful retry or reopen establishes which snapshot survived.
    /// A raw key has no KDF parameters, so snapshots it seals carry no KDF block.
    pub fn rotate_encryption_key(&mut self, mut new_key: [u8; 32]) -> Result<()> {
        let res = self.rotate_encryption_key_with_kdf(new_key, None);
        xchacha20::zeroize_bytes(&mut new_key);
        res
    }

    // `kdf` replaces the recorded KDF parameters together with the key, and is rolled back
    // with it when the rewrite fails before the new snapshot is installed.
    fn rotate_encryption_key_with_kdf(
        &mut self,
        mut new_key: [u8; 32],
        kdf: Option<EdgeKdfParams>,
    ) -> Result<()> {
        #[cfg(not(target_arch = "wasm32"))]
        let drained = match self.checkpoint_before_rotation() {
            Ok(drained) => drained,
            Err(e) => {
                xchacha20::zeroize_bytes(&mut new_key);
                return Err(e);
            }
        };
        #[cfg(target_arch = "wasm32")]
        let drained = false;
        let old_key = self.encryption_key.take();
        let old_kdf = std::mem::replace(&mut self.edge_kdf, kdf);
        let old_epoch = self.wal_encryption_epoch;
        self.flight_recorder
            .rotate_encryption_key(Some(FlightEncryptionKey::from_bytes(new_key)));
        self.encryption_key = Some(EdgeEncryptionKey(Box::new(new_key)));
        xchacha20::zeroize_bytes(&mut new_key);
        self.wal_encryption_epoch = self.wal_encryption_epoch.saturating_add(1);

        #[cfg(not(target_arch = "wasm32"))]
        let needs_rewrite = self.native_wal.is_some() || !self.wal_buf.is_empty();
        #[cfg(target_arch = "wasm32")]
        let needs_rewrite = !self.wal_buf.is_empty();

        // A WAL drained above was just truncated and synced, with no append since, so only
        // the new-key snapshot and its directory entry remain to be made durable. Any
        // other WAL, even an empty one, is truncated and synced after them, as checkpoint()
        // does, so that after Ok no old-key frames can reappear next to the new snapshot.
        if needs_rewrite && let Err(e) = self.checkpoint_inner(!drained) {
            if self.checkpoint_pending() {
                // The new-key snapshot is already installed, with no old-key WAL left.
                return Err(e);
            }
            let rollback_fr = old_key
                .as_ref()
                .map(|k| FlightEncryptionKey::from_bytes(*k.0));
            self.flight_recorder.rotate_encryption_key(rollback_fr);
            self.encryption_key = old_key;
            self.edge_kdf = old_kdf;
            self.wal_encryption_epoch = old_epoch;
            return Err(e);
        }
        // `old_key` drops here, volatile-zeroizing the retired key.
        Ok(())
    }

    /// Enable/disable storing raw `f32` vectors alongside compact 4x-smaller SQ8 vectors.
    pub fn set_store_exact_f32(&mut self, enabled: bool) {
        self.store_exact_f32 = enabled;
    }

    /// Configure the bounded capacity for the robotics sensor telemetry ring buffer.
    pub fn set_max_sensor_frames(&mut self, max_frames: usize) {
        self.max_sensor_frames = max_frames.min(MAX_SECTION_ITEMS);
        while self.sensor_frames.len() > self.max_sensor_frames {
            self.evict_oldest_sensor_frame();
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq += 1;
        s
    }

    fn peek_timestamp_ms(&self, provided: u64) -> (u64, bool) {
        if provided > 0 {
            return (provided, false);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => (d.as_millis() as u64, false),
                Err(_) => (self.next_seq, true),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            (self.next_seq, true)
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
        parse_attrs(&s)
    }

    // ── 1. Universal Content-Addressed Blobs (FastCDC + BLAKE3 + LZ4) ────────────────────────────

    /// Store arbitrary binary or text bytes in the universal FastCDC + BLAKE3 + LZ4 chunk pool.
    /// Returns the 64-char hex BLAKE3 hash of the full logical payload.
    pub fn put_blob(&mut self, bytes: &[u8]) -> Result<String> {
        let should_wal = self.wal_enabled && !self.wal_replaying;
        if should_wal && bytes.len() > MAX_EDGE_WAL_FRAME_BYTES {
            let err = too_large("WAL frame exceeds max uncompressed blob size");
            self.wal_last_error = Some(err.to_string());
            return Err(err);
        }
        self.admit(Self::blob_growth(bytes.len()))?;
        if should_wal {
            let hash = blake3::hash(bytes);
            // A reference replays only if the blob is durable. One a peer sync added has no
            // record of its own, so log its bytes.
            let existed = self.chunks.blobs.contains_key(&hash)
                && !self.sync_unlogged_blobs.contains(&hash);
            let mut p = Vec::with_capacity(if existed { 33 } else { bytes.len().min(4096) + 16 });
            if existed {
                p.push(0u8);
                p.extend_from_slice(&hash);
            } else {
                p.push(1u8);
                v_enc(bytes.len() as u64, &mut p);
                let comp = lz4::compress(bytes);
                write_bytes(&mut p, &comp);
            }
            self.append_wal_frame_no_checkpoint(WAL_OP_PUT_BLOB, &p)?;
            self.sync_unlogged_blobs.remove(&hash);
        }
        let (h, _) = self.chunks.put(bytes);
        if should_wal {
            self.maybe_auto_checkpoint();
        }
        Ok(hex_encode(&h))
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
        let log = self.wal_enabled && !self.wal_replaying;
        if log && bytes.len() > MAX_EDGE_WAL_FRAME_BYTES {
            let err = too_large("WAL frame exceeds max");
            self.wal_last_error = Some(err.to_string());
            return Err(err);
        }
        let frame_hash = blake3::hash(bytes);
        if self.frames.contains_key(&frame_hash) {
            self.admit(10 + format.len())?;
            if log {
                let mut p = Vec::with_capacity(40 + format.len());
                p.push(0u8);
                p.extend_from_slice(&frame_hash);
                write_str(&mut p, format);
                self.append_wal_frame_no_checkpoint(WAL_OP_PUT_FRAME, &p)?;
            }
            let _ = self.strings.intern(format);
            self.frame_logical_bytes += bytes.len() as u64;
            if let Some(existing) = self.frames.get_mut(&frame_hash) {
                existing.ref_count += 1;
            }
            if log {
                self.maybe_auto_checkpoint();
            }
            return Ok(hex_encode(&frame_hash));
        }

        self.admit(Self::blob_growth(bytes.len()).saturating_add(170 + format.len()))?;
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
                v_enc(width as u64, &mut p);
                v_enc(height as u64, &mut p);
                write_str(&mut p, format);
                v_enc(bytes.len() as u64, &mut p);
                write_bytes(&mut p, &d.delta_lz4);
            } else {
                p.push(1u8);
                v_enc(width as u64, &mut p);
                v_enc(height as u64, &mut p);
                write_str(&mut p, format);
                v_enc(bytes.len() as u64, &mut p);
                write_bytes(&mut p, &direct_lz4);
            }
            Some(p)
        } else {
            None
        };

        if let Some(p) = wal_frame_payload {
            self.append_wal_frame_no_checkpoint(WAL_OP_PUT_FRAME, &p)?;
        }
        let format_id = self.strings.intern(format);
        self.frame_logical_bytes += bytes.len() as u64;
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
        if log {
            self.maybe_auto_checkpoint();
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
            .ok_or_else(|| not_found("frame not found"))?
            .raw_len as usize;

        let base_blob = loop {
            if deltas.len() > (MAX_FRAME_DELTA_CHAIN as usize) + 2 {
                return Err(corrupt("frame delta cycle or depth exceeded"));
            }
            let entry = self
                .frames
                .get(&curr)
                .ok_or_else(|| corrupt("missing base frame"))?;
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
                return Err(corrupt("frame XOR delta length mismatch"));
            }
            for (b, d) in buf.iter_mut().zip(delta.iter()) {
                *b ^= *d;
            }
        }
        if buf.len() != expected_len {
            return Err(corrupt("reconstructed frame length mismatch"));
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
    ) -> Result<[u8; 32]> {
        let mut prefix_hashes = Vec::new();
        let mut curr = prefix_head;
        while let Some(h) = curr {
            if prefix_hashes.len() >= 100_000 {
                return Err(corrupt("WAL Merkle prefix depth exceeded"));
            }
            let parent = self
                .merkle_nodes
                .get(&h)
                .ok_or_else(|| corrupt("WAL references unknown Merkle prefix"))?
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
        Ok(ic.head)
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

        let kv_pos = self
            .trace_last_kv
            .binary_search_by(|(k, _, _)| k.as_str().cmp(trace_id));
        if let Ok(idx) = kv_pos {
            let (_, prev_turns, prev_ratio) = self.trace_last_kv[idx];
            if prev_turns >= 1
                && total_turns >= 2
                && (contiguous_reused == 0
                    || (prev_ratio >= 0.4 && prev_ratio - kv_cache_reuse_ratio >= 0.4))
            {
                self.capacity.inline_bytes += (trace_id.len() + span_id.len()) as u64;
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
        }
        if total_turns > 0 {
            match kv_pos {
                Ok(idx) => {
                    self.trace_last_kv[idx].1 = total_turns;
                    self.trace_last_kv[idx].2 = kv_cache_reuse_ratio;
                }
                Err(idx) => {
                    self.capacity.inline_bytes += trace_id.len() as u64;
                    self.trace_last_kv.insert(
                        idx,
                        (trace_id.to_string(), total_turns, kv_cache_reuse_ratio),
                    );
                }
            }
        }

        InternChainResult {
            head: parent.unwrap_or([0u8; 32]),
            reused_prefix_turns,
            new_nodes,
            logical_bytes,
            physical_added,
            kv_cache_reuse_ratio,
        }
    }

    /// Read-only prefix lookup mirroring `intern_message_chain` so WAL frames can be
    /// validated and appended before any Merkle-DAG or span mutation occurs.
    fn compute_message_prefix(
        &self,
        role_contents: &[(String, String)],
    ) -> (Option<[u8; 32]>, usize) {
        let mut parent = None;
        let mut prefix_head = None;
        let mut prefix_len = 0usize;
        for (idx, (role, content)) in role_contents.iter().enumerate() {
            let node_hash = compute_merkle_node_hash(parent, role, content.as_bytes());
            if self.merkle_nodes.contains_key(&node_hash) {
                prefix_head = Some(node_hash);
                prefix_len = idx + 1;
                parent = Some(node_hash);
            } else {
                break;
            }
        }
        (prefix_head, prefix_len)
    }

    /// Ingest a multi-turn conversation with BLAKE3 Merkle-DAG prefix deduplication and LZ4 chunking.
    pub fn ingest_messages(
        &mut self,
        trace_id: &str,
        role_contents: &[(String, String)],
        mut meta: EdgeSpanMeta,
    ) -> Result<EdgeIngestResult> {
        let span_id = match meta.span_id.take().filter(|s| !s.is_empty()) {
            Some(id) => id,
            None => random_edge_id("sp_")?,
        };
        let trace_id_eff = if trace_id.is_empty() {
            random_edge_id("tr_")?
        } else {
            trace_id.to_string()
        };
        let (ts, _) = self.peek_timestamp_ms(meta.timestamp_ms);
        if meta.name.is_none() {
            meta.name = Some("llm.chat".into());
        }

        let should_wal = self.wal_enabled && !self.wal_replaying;
        if should_wal || self.limited_store() {
            let (prefix_head, prefix_len) = self.compute_message_prefix(role_contents);
            let mut p = Vec::with_capacity(256);
            write_str(&mut p, &span_id);
            write_str(&mut p, &trace_id_eff);
            v_enc(ts, &mut p);
            write_opt_hash(&mut p, prefix_head);
            let tail = &role_contents[prefix_len..];
            v_enc(tail.len() as u64, &mut p);
            for (r, c) in tail {
                write_str(&mut p, r);
                write_str(&mut p, c);
            }
            encode_span_meta_wal(&mut p, &meta);
            self.admit_span(p.len(), &trace_id_eff, &span_id, tail.len())?;
            if should_wal {
                self.append_wal_frame_no_checkpoint(WAL_OP_INGEST_MESSAGES, &p)?;
            }
        }

        // WAL frame is durable; now commit in-memory state infallibly.
        let _ = self.alloc_seq();
        let ic = self.intern_message_chain(&trace_id_eff, &span_id, role_contents);
        let head_hex = if role_contents.is_empty() {
            String::new()
        } else {
            hex_encode(&ic.head)
        };
        let prompt_h = if role_contents.is_empty() { None } else { Some(ic.head) };
        self.push_span_record(span_id.clone(), trace_id_eff.clone(), ts, meta, prompt_h);

        if should_wal {
            self.maybe_auto_checkpoint();
        }

        Ok(EdgeIngestResult {
            span_id,
            trace_id: trace_id_eff,
            head_hash: head_hex,
            total_turns: role_contents.len(),
            reused_prefix_turns: ic.reused_prefix_turns,
            new_nodes: ic.new_nodes,
            logical_bytes: ic.logical_bytes,
            physical_bytes_added: ic.physical_added,
            kv_cache_reuse_ratio: ic.kv_cache_reuse_ratio,
        })
    }

    /// Reconstruct the complete `(role, content)` conversation in `O(turns)` from a head Merkle hash.
    pub fn reconstruct_conversation(&self, head_hex: &str) -> Result<Vec<(String, String)>> {
        let mut curr = Some(parse_hash32(head_hex)?);
        let mut turns = Vec::new();
        let mut steps = 0usize;
        while let Some(h) = curr {
            steps += 1;
            if steps > 100_000 {
                return Err(corrupt("Merkle-DAG cycle or depth limit exceeded"));
            }
            let node = self
                .merkle_nodes
                .get(&h)
                .ok_or_else(|| not_found("Merkle node not found"))?;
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
        #[cfg(test)]
        KV_CACHE_STATS_CALLS.set(KV_CACHE_STATS_CALLS.get() + 1);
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
            return Err(inv_arg("vector id must not be empty"));
        }
        validate_vector(vector)?;

        let log = self.wal_enabled && !self.wal_replaying;
        if log || self.limited_store() {
            let mut p = Vec::with_capacity(64 + vector.len() * 4);
            write_str(&mut p, id);
            write_str(&mut p, namespace);
            write_f32_slice(&mut p, vector);
            write_opt_str(&mut p, text);
            if metadata.is_empty() {
                p.push(0u8);
            } else {
                p.push(1u8);
                write_str(&mut p, &JsonValue::Object(metadata.clone()).to_canonical_string());
            }
            self.admit(Self::blob_growth(p.len()) + 2 * vector.len() + 512)?;
            if log {
                self.append_wal_frame_no_checkpoint(WAL_OP_UPSERT_VECTOR, &p)?;
            }
        }
        let namespace_id = self.strings.intern(namespace);
        let vec_hash = self.vector_pool.intern(vector, self.store_exact_f32);
        let text_blob = self.intern_optional_text(text);
        let metadata_blob = self.intern_attrs(&metadata);

        if let Some(index) = self.bm25.get_mut() {
            index.index_vector(&self.chunks, id, namespace, text_blob);
        }

        if !self.vectors.contains_key(id) {
            self.capacity.inline_bytes += id.len() as u64;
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
        if log {
            self.maybe_auto_checkpoint();
        }
        Ok(())
    }

    /// Cosine similarity vector search (FWHT 4-bit RaBitQ prefilter for large sets + SQ8/exact rerank).
    pub fn search_vectors(
        &self,
        query: &[f32],
        namespace: Option<&str>,
        top_k: usize,
    ) -> Vec<EdgeSearchHit> {
        self.search_vectors_with_metric(query, namespace, top_k, EdgeDistanceMetric::Cosine)
    }

    /// On-device FWHT 4-bit RaBitQ cosine vector search (`dim/2` bytes/vector FastScan prefilter + rerank).
    pub fn search_vectors_rabitq4(
        &self,
        query: &[f32],
        namespace: Option<&str>,
        top_k: usize,
    ) -> Vec<EdgeSearchHit> {
        self.search_vectors_rabitq4_with_metric(query, namespace, top_k, EdgeDistanceMetric::Cosine)
    }

    /// On-device FWHT 4-bit RaBitQ vector search supporting Cosine, Dot, and L2 metrics.
    pub fn search_vectors_rabitq4_with_metric(
        &self,
        query: &[f32],
        namespace: Option<&str>,
        top_k: usize,
        metric: EdgeDistanceMetric,
    ) -> Vec<EdgeSearchHit> {
        self.search_vectors_inner(query, namespace, top_k, metric, true)
    }

    /// Total packed 4-bit RaBitQ code bytes across all unique vectors in the pool (`dim/2` B/vector).
    pub fn rabitq4_code_bytes(&self) -> usize {
        self.vector_pool
            .vectors
            .values()
            .map(|sv| sv.rabitq4.codes.len())
            .sum()
    }

    /// Vector search supporting Cosine, Dot, or L2 metric with zero NaN panics & deterministic tie-breaking.
    /// Automatically uses FWHT 4-bit RaBitQ FastScan prefiltering when searching large vector sets.
    pub fn search_vectors_with_metric(
        &self,
        query: &[f32],
        namespace: Option<&str>,
        top_k: usize,
        metric: EdgeDistanceMetric,
    ) -> Vec<EdgeSearchHit> {
        self.search_vectors_inner(query, namespace, top_k, metric, false)
    }

    fn search_vectors_inner(
        &self,
        query: &[f32],
        namespace: Option<&str>,
        top_k: usize,
        metric: EdgeDistanceMetric,
        force_rabitq4: bool,
    ) -> Vec<EdgeSearchHit> {
        if top_k == 0 || query.is_empty() || query.iter().any(|x| !x.is_finite()) {
            return Vec::new();
        }
        let q_norm = edge_query_norm(query);
        let cosine = metric == EdgeDistanceMetric::Cosine;
        if cosine && q_norm == 0.0 {
            return Vec::new();
        }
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
                // Without a direction, or without usable codes, it must not take a prefilter slot.
                && !(cosine && sv.norm <= 0.0)
                && (sv.scale.is_finite() || sv.exact_f32.is_some())
            {
                candidates.push((doc, sv));
            }
        }
        if candidates.is_empty() {
            return Vec::new();
        }

        // Stage 1: FWHT 4-bit RaBitQ asymmetric dot-product prefilter (all 3 metrics, 8x smaller than f32)
        // Uses a bounded size-`rerank_k` min-heap: O(N log k) with O(k) memory and fast rejection.
        let prefilter_threshold = (top_k.saturating_mul(8)).max(256);
        let rerank_k = (top_k.saturating_mul(8)).max(64).min(candidates.len());
        let use_rabitq4 = (force_rabitq4 && candidates.len() > rerank_k)
            || (query.len() >= 16 && candidates.len() > prefilter_threshold);
        // A query that is too large to rotate has no code; then rank all candidates exactly.
        let code = use_rabitq4
            .then(|| RabitQ4Code::quantize_query(query))
            .filter(|(_, q_scale, _)| *q_scale > 0.0 || q_norm == 0.0);
        let rerank_pool = if let Some((q_i16, q_scale, q_sum)) = code {
            let mut pool = Vec::new();
            let mut heap: Vec<(f64, usize)> = Vec::with_capacity(rerank_k);
            for (idx, &(doc, sv)) in candidates.iter().enumerate() {
                if sv.norm > 0.0 && sv.rabitq4.scale == 0.0 && sv.rabitq4.offset == 0.0 {
                    // Too large to rotate. Rank it exactly, beside the best of the others.
                    pool.push((doc, sv));
                    continue;
                }
                let sc_raw = sv.score_rabitq4(&q_i16, q_scale, q_sum, q_norm, metric);
                let sc = if sc_raw.is_finite() { sc_raw } else { f64::NEG_INFINITY };
                if heap.len() < rerank_k {
                    heap.push((sc, idx));
                    let mut i = heap.len() - 1;
                    while i > 0 {
                        let p = (i - 1) >> 1;
                        if heap[i].0.total_cmp(&heap[p].0).is_lt() {
                            heap.swap(i, p);
                            i = p;
                        } else {
                            break;
                        }
                    }
                } else if sc.total_cmp(&heap[0].0).is_gt() {
                    heap[0] = (sc, idx);
                    let mut i = 0;
                    loop {
                        let l = (i << 1) + 1;
                        if l >= heap.len() {
                            break;
                        }
                        let r = l + 1;
                        let smallest = if r < heap.len()
                            && heap[r].0.total_cmp(&heap[l].0).is_lt()
                        {
                            r
                        } else {
                            l
                        };
                        if heap[smallest].0.total_cmp(&heap[i].0).is_lt() {
                            heap.swap(i, smallest);
                            i = smallest;
                        } else {
                            break;
                        }
                    }
                }
            }
            pool.extend(heap.into_iter().map(|(_, idx)| candidates[idx]));
            pool
        } else {
            candidates
        };

        // Stage 2: Exact (or high-precision SQ8) rerank
        let mut scored: Vec<(&InternalVectorDoc, f64)> = rerank_pool
            .into_iter()
            .filter_map(|(doc, sv)| Some((doc, sv.score(query, q_norm, metric)?)))
            .collect();
        heapsort_by(&mut scored, |a, b| b.1.total_cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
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

    #[inline(never)]
    fn build_text_index(&self) -> Box<Bm25Index> {
        let mut index = Box::new(Bm25Index::default());
        for span in &self.spans {
            index.index_span(span, &self.strings, &self.chunks, &self.merkle_nodes);
        }
        for doc in self.vectors.values() {
            let ns = self.strings.resolve(doc.namespace_id);
            index.index_vector(&self.chunks, &doc.id, ns, doc.text_blob);
        }
        for mem in self.memories.values() {
            let user = self.strings.resolve(mem.user_id_str);
            index.index_memory(&self.chunks, &mem.id, user, mem.content_blob);
        }
        index
    }

    fn text_index(&self) -> &Bm25Index {
        self.bm25.get_or_init(|| self.build_text_index())
    }

    /// Number of distinct stored blobs that could not be indexed as text.
    /// Returns `None` until the first text query builds the index.
    pub fn unreadable_text_blobs(&self) -> Option<usize> {
        self.bm25.get().map(|index| index.unreadable_blobs)
    }

    /// Full-text BM25 search across indexed vector docs, spans, and memories.
    /// The first text query builds the index from all current records.
    pub fn search_text(
        &self,
        query: &str,
        namespace: Option<&str>,
        top_k: usize,
    ) -> Vec<EdgeSearchHit> {
        if top_k == 0 || query.is_empty() {
            return Vec::new();
        }
        self.text_index()
            .search(query, namespace, None, top_k)
            .into_iter()
            .map(|(id, kind, ns, score, preview)| {
                let (full_text, metadata) = if kind == "vector" {
                    if let Some(vdoc) = self.vectors.get(id.as_str()) {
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

        let mut results: Vec<EdgeSearchHit> =
            Vec::with_capacity(text_hits.len() + vec_hits.len());
        for (rank, hit) in text_hits.into_iter().enumerate() {
            let rrf = 1.0 / (RRF_K + (rank + 1) as f64);
            if let Some(e) = results.iter_mut().find(|e| e.id == hit.id) {
                e.score += rrf;
            } else {
                results.push(EdgeSearchHit { score: rrf, ..hit });
            }
        }
        for (rank, hit) in vec_hits.into_iter().enumerate() {
            let rrf = 1.0 / (RRF_K + (rank + 1) as f64);
            if let Some(e) = results.iter_mut().find(|e| e.id == hit.id) {
                e.score += rrf;
                if e.metadata.is_empty() && !hit.metadata.is_empty() {
                    e.metadata = hit.metadata;
                }
                if e.text.is_none() && hit.text.is_some() {
                    e.text = hit.text;
                }
            } else {
                results.push(EdgeSearchHit { score: rrf, ..hit });
            }
        }

        heapsort_by(&mut results, |a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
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
        let (wall_ms, wall_used_seq) = self.peek_timestamp_ms(0);
        self.remember_at(
            id,
            user_id,
            content,
            embedding,
            valid_from_ms,
            importance,
            wall_ms,
        )?;
        if wall_used_seq {
            let _ = self.alloc_seq();
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn remember_at(
        &mut self,
        id: &str,
        user_id: &str,
        content: &str,
        embedding: Option<Vec<f32>>,
        valid_from_ms: u64,
        importance: f32,
        wall_ms: u64,
    ) -> Result<()> {
        let next = self
            .memory_clock_ms
            .checked_add(1)
            .ok_or_else(|| inv_arg("memory write clock exhausted"))?;
        let ingested_at_ms = wall_ms.max(next);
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
            return Err(inv_arg("memory id must not be empty"));
        }
        if user_id.is_empty() {
            return Err(inv_arg("user_id must not be empty"));
        }
        if !importance.is_finite() {
            return Err(inv_arg("importance must be finite"));
        }
        if let Some(ref emb) = embedding {
            validate_vector(emb)?;
        }
        self.admit(
            Self::blob_growth(content.len())
                + id.len()
                + user_id.len()
                + embedding.as_ref().map_or(0, |v| 6 * v.len())
                + 256,
        )?;
        let clamped_importance = importance.clamp(0.0, 1.0);
        let log = self.wal_enabled && !self.wal_replaying;
        if log {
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
            v_enc(valid_from_ms, &mut p);
            v_enc(ingested_at_ms, &mut p);
            p.extend_from_slice(&clamped_importance.to_le_bytes());
            self.append_wal_frame_no_checkpoint(WAL_OP_REMEMBER, &p)?;
        }

        let vec_hash = embedding
            .as_deref()
            .map(|emb| self.vector_pool.intern(emb, self.store_exact_f32));

        let user_id_str = self.strings.intern(user_id);
        let (content_blob, _) = self.chunks.put(content.as_bytes());

        if let Some(index) = self.bm25.get_mut() {
            index.index_memory(&self.chunks, id, user_id, content_blob);
        }

        if !self.memories.contains_key(id) {
            self.capacity.inline_bytes += id.len() as u64;
        }
        self.memory_clock_ms = self.memory_clock_ms.max(ingested_at_ms);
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
        if log {
            self.maybe_auto_checkpoint();
        }
        Ok(())
    }

    /// Close a memory's valid-time window `[valid_from_ms, invalid_at_ms)`.
    pub fn invalidate_memory(&mut self, id: &str, invalid_at_ms: u64) -> Result<bool> {
        if !self.memories.contains_key(id) {
            return Ok(false);
        }
        let should_wal = self.wal_enabled && !self.wal_replaying;
        if should_wal {
            let mut p = Vec::with_capacity(16 + id.len());
            write_str(&mut p, id);
            v_enc(invalid_at_ms, &mut p);
            self.append_wal_frame_no_checkpoint(WAL_OP_INVALIDATE_MEMORY, &p)?;
        }
        if let Some(mem) = self.memories.get_mut(id) {
            mem.valid_until_ms = Some(invalid_at_ms);
        }
        if should_wal {
            self.maybe_auto_checkpoint();
        }
        Ok(true)
    }

    /// Add a directed semantic knowledge-graph edge between two memories/entities.
    /// Returns `Ok(false)` when the edge already exists. A refused store budget or a failed
    /// WAL append returns `Err` and leaves no edge behind.
    pub fn add_memory_edge(&mut self, from_id: &str, relation: &str, to_id: &str) -> Result<bool> {
        self.add_memory_edge_checked(from_id, relation, to_id)
    }

    pub fn add_memory_edge_checked(
        &mut self,
        from_id: &str,
        relation: &str,
        to_id: &str,
    ) -> Result<bool> {
        if self.memory_edge_exists(from_id, relation, to_id) {
            return Ok(false);
        }
        self.admit(42 + from_id.len() + relation.len() + to_id.len())?;
        let log = self.wal_enabled && !self.wal_replaying;
        if log {
            let mut p = Vec::with_capacity(16 + from_id.len() + relation.len() + to_id.len());
            write_str(&mut p, from_id);
            write_str(&mut p, relation);
            write_str(&mut p, to_id);
            self.append_wal_frame_no_checkpoint(WAL_OP_ADD_MEMORY_EDGE, &p)?;
        }
        self.insert_memory_edge(from_id, relation, to_id);
        if log {
            self.maybe_auto_checkpoint();
        }
        Ok(true)
    }

    fn memory_edge_exists(&self, from_id: &str, relation: &str, to_id: &str) -> bool {
        self.memory_edge_index
            .contains(&sync_page::edge_hash(from_id, relation, to_id))
    }

    fn insert_memory_edge(&mut self, from_id: &str, relation: &str, to_id: &str) {
        self.memory_edge_index
            .insert(sync_page::edge_hash(from_id, relation, to_id));
        self.capacity.inline_bytes += (from_id.len() + to_id.len()) as u64;
        self.memory_edges.push(InternalMemoryEdge {
            from_id: from_id.to_string(),
            relation_id: self.strings.intern(relation),
            to_id: to_id.to_string(),
        });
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
        let mut valid_mems: Vec<&InternalMemory> = self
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
        heapsort_by(&mut valid_mems, |a, b| a.id.cmp(&b.id));

        let has_text = !query_text.trim().is_empty();
        let valid_vec = query_vec.filter(|v| !v.is_empty() && v.iter().all(|x| x.is_finite()));

        let mut mem_scores = vec![0.0f64; valid_mems.len()];

        if has_text {
            let ns = concat2("mem:", user_id);
            // The index also holds invalidated versions, so a top-k cut before
            // the valid-time filter can hide every valid memory. Score all
            // matches in this namespace and rank only the valid ones.
            let bm25_hits = self
                .text_index()
                .search(query_text, Some(&ns), Some("memory"), usize::MAX);
            let mut rank = 0usize;
            for (id, _, _, _, _) in bm25_hits {
                if let Ok(idx) = valid_mems.binary_search_by(|m| m.id.as_str().cmp(id.as_str())) {
                    rank += 1;
                    mem_scores[idx] += 1.0 / (RRF_K + rank as f64);
                }
            }
        }

        if let Some(qv) = valid_vec {
            let q_norm = edge_query_norm(qv);
            let mut vec_ranked: Vec<(usize, f64)> = Vec::new();
            for (idx, mem) in valid_mems.iter().enumerate() {
                if let Some(vh) = mem.vec_hash
                    && let Some(sv) = self.vector_pool.get(&vh)
                    && sv.dim as usize == qv.len()
                    && let Some(sim) = sv.score(qv, q_norm, EdgeDistanceMetric::Cosine)
                {
                    vec_ranked.push((idx, sim));
                }
            }
            heapsort_by(&mut vec_ranked, |a, b| {
                b.1.total_cmp(&a.1)
                    .then_with(|| valid_mems[a.0].id.cmp(&valid_mems[b.0].id))
            });
            for (rank, (idx, _)) in vec_ranked.into_iter().enumerate() {
                mem_scores[idx] += 1.0 / (RRF_K + (rank + 1) as f64);
            }
        }

        let mut ranked: Vec<(&InternalMemory, f64)> = if !has_text && valid_vec.is_none() {
            valid_mems
                .iter()
                .map(|m| (*m, m.importance as f64))
                .collect()
        } else {
            valid_mems
                .iter()
                .enumerate()
                .filter_map(|(idx, mem)| {
                    let base = mem_scores[idx];
                    if base == 0.0 {
                        return None;
                    }
                    let weighted = base * (0.7 + 0.6 * (mem.importance as f64));
                    Some((*mem, weighted))
                })
                .collect()
        };

        heapsort_by(&mut ranked, |a, b| {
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
                            .get(edge.to_id.as_str())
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
                            .get(edge.from_id.as_str())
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
        let span_id = if span.span_id.is_empty() {
            random_edge_id("sp_")?
        } else {
            span.span_id
        };
        let trace_id = if span.trace_id.is_empty() {
            random_edge_id("tr_")?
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
        // A link to a missing turn cannot be read, and a sync receiver refuses the span.
        if span.messages.as_ref().is_none_or(Vec::is_empty)
            && prompt_head_hash.is_some_and(|h| !self.merkle_nodes.contains_key(&h))
        {
            return Err(not_found("Merkle node not found"));
        }

        let (ts, ts_used_seq) = self.peek_timestamp_ms(span.timestamp_ms);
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
        let log = self.wal_enabled && !self.wal_replaying;
        let messages = span.messages.as_deref().filter(|m| !m.is_empty());
        if log || self.limited_store() {
            let tail = messages.map(|msgs| {
                let (prefix, len) = self.compute_message_prefix(msgs);
                (prefix, &msgs[len..])
            });
            let payload = encode_wal_span_payload(&span_id, &trace_id, ts, &meta, tail, prompt_head_hash);
            self.admit_span(payload.len(), &trace_id, &span_id, tail.map_or(0, |(_, t)| t.len()))?;
            if log {
                self.append_wal_frame_no_checkpoint(WAL_OP_INGEST_SPAN, &payload)?;
            }
        }
        if ts_used_seq {
            self.alloc_seq();
        }
        self.alloc_seq();
        if let Some(msgs) = messages {
            let ic = self.intern_message_chain(&trace_id, &span_id, msgs);
            prompt_head_hash = Some(ic.head);
        }
        self.push_span_record(span_id, trace_id, ts, meta, prompt_head_hash);
        if log {
            self.maybe_auto_checkpoint();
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
        heapsort_by(&mut items, |&(ia, sa), &(ib, sb)| {
            sa.timestamp_ms.cmp(&sb.timestamp_ms).then_with(|| ia.cmp(&ib))
        });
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
    ///
    /// Here `->` means "later in the trace", with any number of spans in between. The server
    /// writes that as `>>` and uses `->` for the very next span. Server operators (`>>`,
    /// `TOOL(name)` and repeat counts such as `{>=3}`) are refused with an error. A name that
    /// contains `(` or `{` is written as `name:...` or `tool:...`.
    pub fn match_trajectory(&self, pattern: &str) -> Result<Vec<String>> {
        let mut steps: Vec<&str> = Vec::new();
        let pb = pattern.as_bytes();
        let mut start = 0usize;
        let mut i = 0usize;
        while i + 1 < pb.len() {
            if pb[i] == b'-' && pb[i + 1] == b'>' {
                let seg = pattern[start..i].trim();
                if !seg.is_empty() {
                    refuse_server_operator(seg)?;
                    steps.push(seg);
                }
                i += 2;
                start = i;
            } else {
                i += 1;
            }
        }
        let tail = pattern[start..].trim();
        if !tail.is_empty() {
            refuse_server_operator(tail)?;
            steps.push(tail);
        }
        if steps.is_empty() {
            return Ok(Vec::new());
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
        heapsort_ord(&mut matched);
        Ok(matched)
    }

    /// Detect on-device infinite agent tool/step loops (direct repeats and period-2/3 cycles).
    pub fn detect_agent_loops(&self, min_repeats: usize) -> Vec<EdgeLoopFinding> {
        let threshold = min_repeats.max(2);
        let mut findings = Vec::new();
        for trace_id in self.trace_spans.sorted_str_keys() {
            let spans = self.ordered_trace_spans(trace_id);
            if spans.len() < threshold {
                continue;
            }
            let sigs: Vec<String> = spans
                .iter()
                .map(|s| {
                    if let Some(tid) = s.tool_name_id {
                        concat2("tool:", self.strings.resolve(tid))
                    } else {
                        let k = self.strings.resolve(s.kind_id);
                        let n = self.strings.resolve(s.name_id);
                        let mut out = String::with_capacity(k.len() + 1 + n.len());
                        out.push_str(k);
                        out.push(':');
                        out.push_str(n);
                        out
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
                            trace_id: trace_id.to_string(),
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
    ) -> Result<()> {
        if values.len() > MAX_SNAPSHOT_SENSOR_SAMPLES {
            return Err(too_large("sensor frame exceeds sample budget"));
        }
        // Older Rust and ABI writers persisted NaN and infinity. Replay those
        // samples bit-for-bit, as snapshot loading does, but reject new writes.
        if !self.wal_replaying && values.iter().any(|v| !v.is_finite()) {
            return Err(inv_arg("sensor values must be finite"));
        }
        if self.max_sensor_frames == 0 {
            return Ok(());
        }
        let (ts, _) = self.peek_timestamp_ms(timestamp_ms);
        let should_wal = self.wal_enabled && !self.wal_replaying;
        self.admit(84 + episode_id.len() + modality.len() + values.len() * 4)?;
        if should_wal {
            let mut p = Vec::with_capacity(32 + episode_id.len() + modality.len() + values.len() * 4);
            write_str(&mut p, episode_id);
            v_enc(ts, &mut p);
            write_str(&mut p, modality);
            write_f32_slice(&mut p, &values);
            self.append_wal_frame_no_checkpoint(WAL_OP_INGEST_SENSOR_FRAME, &p)?;
        }

        let ep_id = self.strings.intern(episode_id);
        let mod_id = self.strings.intern(modality);
        let stream_key = SensorStateMap::key(ep_id, mod_id);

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

        // Evict BEFORE delta-encoding so if the evicted frame was the only frame for `stream_key`,
        // `sensor_last_state` is cleared first and the incoming frame is encoded as a fresh keyframe
        // rather than an orphaned delta.
        // sensor_logical_bytes is the exact running sample count times four. Resize,
        // replay and the regular ingest path all maintain it via the same eviction.
        while !self.sensor_frames.is_empty()
            && (self.sensor_frames.len() >= self.max_sensor_frames
                || self.sensor_logical_bytes / 4 > (MAX_SNAPSHOT_SENSOR_SAMPLES - values.len()) as u64)
        {
            self.evict_oldest_sensor_frame();
        }

        let last_entry = self.sensor_last_state.get(stream_key);
        let force_keyframe = last_entry.is_none_or(|(_, since_kf)| since_kf >= SENSOR_KEYFRAME_INTERVAL);
        let prev = if force_keyframe {
            None
        } else {
            last_entry.map(|(v, _)| v)
        };
        let (is_keyframe, encoded) = encode_sensor_values(&values, prev);
        let logical_len = (values.len() * 4) as u64;
        let stored_len = encoded.len() as u64;

        let since_kf = if is_keyframe {
            0
        } else {
            last_entry.map_or(0, |(_, c)| c + 1)
        };
        self.sensor_last_state.insert(stream_key, values, since_kf);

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
        if should_wal {
            self.maybe_auto_checkpoint();
        }
        Ok(())
    }

    fn evict_oldest_sensor_frame(&mut self) {
        let Some(old) = self.sensor_frames.pop_front() else {
            return;
        };
        let key = (old.episode_id_str, old.modality_id);
        let decoded_old =
            decode_sensor_values(old.is_keyframe, old.dim as usize, &old.encoded, None).ok();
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
            if !promoted {
                self.sensor_last_state
                    .remove(SensorStateMap::key(key.0, key.1));
            }
        }
    }

    /// Reconstruct lossless sensor frames (optionally filtered by `episode_id` and/or `modality`).
    pub fn get_sensor_frames(
        &self,
        episode_id: Option<&str>,
        modality: Option<&str>,
    ) -> Result<Vec<EdgeSensorFrame>> {
        let mut states = SensorStateMap::default();
        let mut out = Vec::new();
        for f in &self.sensor_frames {
            let key = SensorStateMap::key(f.episode_id_str, f.modality_id);
            let vals = decode_sensor_values(
                f.is_keyframe,
                f.dim as usize,
                &f.encoded,
                states.get(key).map(|(v, _)| v),
            )?;
            states.insert(key, vals.clone(), 0);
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

    /// Number of stored spans, without the cost of a full [`Self::stats`].
    pub(crate) fn span_count(&self) -> usize {
        self.spans.len()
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
            sensor_frames_trimmed_on_load: self.sensor_frames_trimmed_on_load,
            kv_cache: self.kv_cache_stats(),
            dedup: self.dedup_stats(),
        }
    }

    // ── 9. Lightweight Embedded SQL Engine ───────────────────────────────────────────────────────

    /// Execute embedded SQL over virtual tables:
    /// `spans`, `memories`, `vectors`, `sensors`, `kv_cache`, `agent_loops`, `dedup_stats`.
    ///
    /// Text and attribute values that a query keeps are limited to 128 MiB in total. A query above
    /// that fails with `ERR_PAYLOAD_TOO_LARGE`.
    pub fn query_sql(&self, sql: &str) -> Result<EdgeQueryResult> {
        let parsed = parse_edge_sql(sql)?;
        let rows = self.materialize_table(&parsed.table)?;
        let mut budget = MAX_SQL_TEXT_BYTES;
        let where_cols: Vec<&str> = parsed.where_clauses.iter().map(|p| p.col.as_str()).collect();
        let matches = |row: &SqlRow| -> Result<bool> {
            // Predicate values are temporary, but still bounded before decompression.
            let mut predicate_budget = MAX_SQL_TEXT_BYTES;
            let cells = self.sql_cells(row, &where_cols, &mut predicate_budget)?;
            Ok(parsed.where_clauses.iter().zip(&cells).all(|(p, val)| eval_sql_pred(val, p)))
        };

        let is_grouped =
            !parsed.group_by.is_empty() || parsed.select_items.iter().any(|s| s.agg.is_some());
        let columns: Vec<String> = if parsed.select_star && !is_grouped {
            default_table_columns(&parsed.table)
        } else {
            parsed.select_items.iter().map(|item| item.output_name()).collect()
        };
        let sources: Vec<&str> = if parsed.select_star {
            columns.iter().map(String::as_str).collect()
        } else {
            parsed.select_items.iter().map(|item| item.expr.as_str()).collect()
        };
        let order_idx = parsed.order_by.as_ref().and_then(|(order_col, _)| {
            columns.iter().position(|c| c.eq_ignore_ascii_case(order_col)).or_else(|| {
                parsed.select_items.iter().position(|it| {
                    it.raw_label.eq_ignore_ascii_case(order_col)
                        || (it.agg.is_none() && it.expr.eq_ignore_ascii_case(order_col))
                })
            })
        });

        // Sort key and index of each result row: into `grouped_rows`, or else into `rows`.
        let mut order: Vec<(JsonValue, usize)> = Vec::new();
        let mut grouped_rows: Vec<Vec<JsonValue>> = Vec::new();
        if is_grouped {
            let extra_order_item = match &parsed.order_by {
                Some((order_col, _)) if order_idx.is_none() => Some(
                    if let Some(gb) =
                        parsed.group_by.iter().find(|c| c.eq_ignore_ascii_case(order_col))
                    {
                        SqlSelectItem {
                            expr: gb.clone(),
                            agg: None,
                            alias: None,
                            raw_label: gb.clone(),
                        }
                    } else if let Some(agg_item) = parse_order_agg(order_col) {
                        agg_item
                    } else {
                        return Err(qparse(
                            "ORDER BY must reference a selected column, alias, GROUP BY column, or aggregate",
                        ));
                    },
                ),
                _ => None,
            };
            let mut items: Vec<&SqlSelectItem> = parsed.select_items.iter().collect();
            items.extend(&extra_order_item);

            // Each column once. COUNT(column) only asks whether a value is NULL, so its text is not
            // kept, and the `*` of COUNT(*) is not a column.
            let mut kept: Vec<&str> = Vec::new();
            let mut counted: Vec<&str> = Vec::new();
            let is_count = |item: &SqlSelectItem| item.agg == Some(SqlAgg::Count);
            let needed = items.iter().filter(|item| !is_count(item)).map(|item| &item.expr);
            for col in parsed.group_by.iter().chain(needed) {
                if !kept.contains(&col.as_str()) {
                    kept.push(col);
                }
            }
            for item in items.iter().filter(|item| is_count(item) && item.expr != "*") {
                if !kept.contains(&item.expr.as_str()) && !counted.contains(&item.expr.as_str()) {
                    counted.push(&item.expr);
                }
            }
            let position = |col: &str| {
                kept.iter().chain(&counted).position(|c| *c == col).unwrap_or(usize::MAX)
            };
            let mut filtered: Vec<Vec<JsonValue>> = Vec::new();
            for row in &rows {
                if matches(row)? {
                    let mut cells = self.sql_cells(row, &kept, &mut budget)?;
                    for &col in &counted {
                        cells.push(if self.sql_cell_present(row, col)? {
                            JsonValue::Bool(true)
                        } else {
                            JsonValue::Null
                        });
                    }
                    filtered.push(cells);
                }
            }

            let mut groups: PoolMap<String, Vec<usize>> = PoolMap::default();
            if parsed.group_by.is_empty() {
                groups.insert(String::new(), (0..filtered.len()).collect());
            } else {
                for (ri, cells) in filtered.iter().enumerate() {
                    let mut key = String::new();
                    for (gi, col) in parsed.group_by.iter().enumerate() {
                        if gi > 0 {
                            key.push('\0');
                        }
                        key.push_str(&cells[position(col)].to_canonical_string());
                    }
                    groups.get_or_insert_default(key).push(ri);
                }
            }
            for gk in groups.sorted_str_keys() {
                let mut vals = Vec::with_capacity(items.len());
                for item in &items {
                    let val = eval_select_agg(&filtered, &groups[gk], item, position(&item.expr));
                    charge_sql_text(&mut budget, &val)?;
                    vals.push(val);
                }
                let key = if extra_order_item.is_some() {
                    vals.pop()
                } else {
                    order_idx.map(|i| vals[i].clone())
                };
                order.push((key.unwrap_or(JsonValue::Null), grouped_rows.len()));
                grouped_rows.push(vals);
            }
        } else {
            let key_col = match &parsed.order_by {
                None => None,
                Some((order_col, _)) => match order_idx {
                    Some(i) => Some(sources[i]),
                    None if parse_order_agg(order_col).is_some() => {
                        return Err(qparse(
                            "aggregate ORDER BY requires GROUP BY or aggregate SELECT",
                        ));
                    }
                    None => Some(order_col.as_str()),
                },
            };
            for (i, row) in rows.iter().enumerate() {
                if key_col.is_none() && parsed.limit.is_some_and(|lim| order.len() >= lim) {
                    break;
                }
                if matches(row)? {
                    let key = self.sql_cells(row, key_col.as_slice(), &mut budget)?.pop();
                    order.push((key.unwrap_or(JsonValue::Null), i));
                }
            }
        }

        if let Some((_, desc)) = parsed.order_by {
            heapsort_by(&mut order, |a, b| {
                let ord = cmp_json_values(&a.0, &b.0);
                let ord = if desc { ord.reverse() } else { ord };
                ord.then_with(|| a.1.cmp(&b.1))
            });
        }
        if let Some(lim) = parsed.limit {
            order.truncate(lim);
        }
        // Load the selected columns last, only for the rows that are returned.
        let mut out_rows = Vec::with_capacity(order.len());
        for (_, i) in order {
            out_rows.push(if is_grouped {
                std::mem::take(&mut grouped_rows[i])
            } else {
                self.sql_cells(&rows[i], &sources, &mut budget)?
            });
        }
        drop(sources);

        Ok(EdgeQueryResult {
            columns,
            rows: out_rows,
        })
    }

    /// Values of `cols` in one table row. An unknown column is NULL. Text and attribute values are
    /// charged to `budget`, stored text before it is loaded.
    #[inline(never)]
    fn sql_cells(&self, row: &SqlRow, cols: &[&str], budget: &mut usize) -> Result<Vec<JsonValue>> {
        let string = |s: &str| JsonValue::String(s.to_string());
        let interned = |id: u32| string(self.strings.resolve(id));
        let int = |v: u64| JsonValue::Int(v as i64);
        let mut attrs: Option<BTreeMap<String, JsonValue>> = None;
        let mut cells = Vec::with_capacity(cols.len());
        for &col in cols {
            // A stored text, or an attribute of the blob.
            let mut text = None;
            let mut attr = None;
            let cell = match row {
                SqlRow::Span(s) => match col {
                    "span_id" => string(&s.span_id),
                    "trace_id" => interned(s.trace_id_str),
                    "name" => interned(s.name_id),
                    "kind" => interned(s.kind_id),
                    "status" => interned(s.status_id),
                    "parent_span_id" => {
                        s.parent_span_id.as_deref().map_or(JsonValue::Null, string)
                    }
                    "model" => s.model_id.map_or(JsonValue::Null, interned),
                    "tool_name" => s.tool_name_id.map_or(JsonValue::Null, interned),
                    "timestamp_ms" => int(s.timestamp_ms),
                    "input_tokens" => int(s.input_tokens),
                    "output_tokens" => int(s.output_tokens),
                    "latency_ms" => JsonValue::Float(s.latency_ms),
                    "cost_usd" => JsonValue::Float(s.cost_usd),
                    "prompt_head_hash" => s
                        .prompt_head_hash
                        .map_or(JsonValue::Null, |h| JsonValue::String(hex_encode(&h))),
                    _ => {
                        match col {
                            "error_message" => text = s.error_blob,
                            "output_text" => text = s.output_blob,
                            _ => attr = col.strip_prefix("attrs.").map(|k| (k, s.attrs_blob)),
                        }
                        JsonValue::Null
                    }
                },
                SqlRow::Memory(m) => match col {
                    "id" => string(&m.id),
                    "user_id" => interned(m.user_id_str),
                    "content" => {
                        text = Some(m.content_blob);
                        // The value of an unreadable blob.
                        string("")
                    }
                    "valid_from_ms" => int(m.valid_from_ms),
                    "ingested_at_ms" => int(m.ingested_at_ms),
                    "valid_until_ms" => m.valid_until_ms.map_or(JsonValue::Null, int),
                    "importance" => JsonValue::Float(m.importance as f64),
                    "active" => JsonValue::Bool(m.valid_until_ms.is_none()),
                    _ => JsonValue::Null,
                },
                SqlRow::Vector(v) => {
                    let stored = self.vector_pool.get(&v.vec_hash);
                    match col {
                        "id" => string(&v.id),
                        "namespace" => interned(v.namespace_id),
                        "dim" => int(stored.map_or(0, |sv| sv.dim as u64)),
                        "norm" => JsonValue::Float(stored.map_or(0.0, |sv| sv.norm as f64)),
                        _ => {
                            if col == "text" {
                                text = v.text_blob;
                            } else {
                                attr = Some((col, v.metadata_blob));
                            }
                            JsonValue::Null
                        }
                    }
                }
                SqlRow::Values(m) => m.get(col).cloned().unwrap_or(JsonValue::Null),
            };
            let cell = if let Some(hash) = text {
                if self.blob_raw_len(hash) > *budget {
                    return Err(sql_text_too_large());
                }
                self.chunks.get_string(&hash).map_or(cell, JsonValue::String)
            } else if let Some((key, blob)) = attr {
                if attrs.is_none() {
                    attrs = Some(self.resolve_attrs_bounded(blob)?);
                }
                match attrs.as_ref().and_then(|attrs| attrs.get(key)) {
                    Some(value) => {
                        // Charge every column that names the attribute, before it is copied.
                        charge_sql_text(budget, value)?;
                        cells.push(value.clone());
                        continue;
                    }
                    None => JsonValue::Null,
                }
            } else {
                cell
            };
            charge_sql_text(budget, &cell)?;
            cells.push(cell);
        }
        Ok(cells)
    }

    /// All attributes of one row. They are dropped with the row, so they have a limit of their own
    /// and do not count toward what the query keeps.
    #[inline(never)]
    fn resolve_attrs_bounded(
        &self,
        blob: Option<[u8; 32]>,
    ) -> Result<BTreeMap<String, JsonValue>> {
        let Some(hash) = blob else {
            return Ok(BTreeMap::new());
        };
        if self.blob_raw_len(hash) > MAX_SQL_TEXT_BYTES {
            return Err(sql_text_too_large());
        }
        let Ok(s) = self.chunks.get_string(&hash) else {
            return Ok(BTreeMap::new());
        };
        check_decoded_json_size(&s, MAX_SQL_TEXT_BYTES)?;
        Ok(parse_attrs(&s))
    }

    /// Is a column of one row not NULL? For COUNT(column), which does not need the stored text.
    #[inline(never)]
    fn sql_cell_present(&self, row: &SqlRow, col: &str) -> Result<bool> {
        Ok(match (row, col) {
            (SqlRow::Span(s), "error_message") => s.error_blob.is_some(),
            (SqlRow::Span(s), "output_text") => s.output_blob.is_some(),
            (SqlRow::Memory(_), "content") => true,
            (SqlRow::Vector(v), "text") => v.text_blob.is_some(),
            _ => {
                // The value is dropped here, so it does not count toward what the query keeps.
                let cells = self.sql_cells(row, &[col], &mut { MAX_SQL_TEXT_BYTES })?;
                !matches!(cells[0], JsonValue::Null)
            }
        })
    }

    /// Rows of a table in table order. Their columns are loaded by [`Self::sql_cells`].
    #[inline(never)]
    fn materialize_table(&self, table: &str) -> Result<Vec<SqlRow<'_>>> {
        match table.to_ascii_lowercase().as_str() {
            "spans" => Ok(self.spans.iter().map(SqlRow::Span).collect()),
            "memories" => {
                let mkeys = self.memories.sorted_str_keys();
                let mut out = Vec::with_capacity(mkeys.len());
                for mk in mkeys {
                    let mem = &self.memories[mk];
                    out.push(SqlRow::Memory(mem));
                }
                Ok(out)
            }
            "vectors" => {
                let vkeys = self.vectors.sorted_str_keys();
                let mut out = Vec::with_capacity(vkeys.len());
                for vk in vkeys {
                    out.push(SqlRow::Vector(&self.vectors[vk]));
                }
                Ok(out)
            }
            "sensors" => {
                let mut out = Vec::with_capacity(self.sensor_frames.len());
                for sf in &self.sensor_frames {
                    let mut m = BTreeMap::new();
                    j_strs(
                        &mut m,
                        &[
                            ("episode_id", self.strings.resolve(sf.episode_id_str)),
                            ("modality", self.strings.resolve(sf.modality_id)),
                        ],
                    );
                    j_ints(
                        &mut m,
                        &[
                            ("timestamp_ms", sf.timestamp_ms as i64),
                            ("dim", sf.dim as i64),
                        ],
                    );
                    j_f64s(
                        &mut m,
                        &[
                            ("mean", sf.mean as f64),
                            ("min_val", sf.min_val as f64),
                            ("max_val", sf.max_val as f64),
                        ],
                    );
                    out.push(SqlRow::Values(m));
                }
                Ok(out)
            }
            "kv_cache" => {
                let kv = self.kv_cache_stats();
                let mut m = BTreeMap::new();
                j_ints(
                    &mut m,
                    &[
                        ("total_conversations", kv.total_conversations as i64),
                        ("total_merkle_nodes", kv.total_merkle_nodes as i64),
                        ("total_logical_bytes", kv.total_logical_bytes as i64),
                        ("total_physical_bytes", kv.total_physical_bytes as i64),
                        ("total_turns_ingested", kv.total_turns_ingested as i64),
                        ("reused_prefix_turns", kv.reused_prefix_turns as i64),
                        ("cache_bust_cliffs", kv.cache_bust_cliffs.len() as i64),
                    ],
                );
                j_f64s(
                    &mut m,
                    &[
                        ("compression_dedup_ratio", kv.compression_dedup_ratio),
                        ("kv_cache_reuse_ratio", kv.kv_cache_reuse_ratio),
                    ],
                );
                Ok(vec![SqlRow::Values(m)])
            }
            "agent_loops" => {
                let loops = self.detect_agent_loops(3);
                let mut out = Vec::with_capacity(loops.len());
                for lp in loops {
                    let mut m = BTreeMap::new();
                    j_strs(
                        &mut m,
                        &[
                            ("trace_id", &lp.trace_id),
                            ("step_signature", &lp.step_signature),
                        ],
                    );
                    j_ints(
                        &mut m,
                        &[
                            ("repeat_count", lp.repeat_count as i64),
                            ("start_index", lp.start_index as i64),
                        ],
                    );
                    out.push(SqlRow::Values(m));
                }
                Ok(out)
            }
            "dedup_stats" => {
                let d = self.dedup_stats();
                let mut m = BTreeMap::new();
                j_ints(
                    &mut m,
                    &[
                        ("logical_bytes_total", d.logical_bytes_total as i64),
                        ("stored_bytes_total", d.stored_bytes_total as i64),
                        ("unique_chunks", d.unique_chunks as i64),
                        ("total_chunk_refs", d.total_chunk_refs as i64),
                        ("unique_strings", d.unique_strings as i64),
                        ("total_string_refs", d.total_string_refs as i64),
                        ("unique_vectors", d.unique_vectors as i64),
                        ("total_vector_refs", d.total_vector_refs as i64),
                        ("frames_stored", d.frames_stored as i64),
                        ("sensor_frames_stored", d.sensor_frames_stored as i64),
                    ],
                );
                j_f64(&mut m, "dedup_ratio", d.dedup_ratio);
                Ok(vec![SqlRow::Values(m)])
            }
            _ => Err(DbError::QueryExec("unknown edge table".into())),
        }
    }

    // ── 10. Single-Buffer / Single-File `.tedge` Binary Snapshot + Cloud NDJSON Sync ─────────────

    /// Serialize the entire database into a self-verifying `.tedge` binary buffer.
    ///
    /// When an encryption key is configured (`is_encrypted() == true`), emits an authenticated
    /// `TEDE` v1 XChaCha20-Poly1305 envelope wrapping the canonical `TEDG` snapshot.
    /// Otherwise emits plaintext `TEDG` v2 (`TEDG\x02`, raw length, CRC32C checksum, LZ4 payload).
    /// At edge format level 2, a key set from a passphrase also writes the `TEDE` KDF block
    /// (see [`Self::set_edge_format_level`]); at level 1 the envelope is unchanged.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if let Some(ref enc_key) = self.encryption_key {
            let kdf = self
                .edge_kdf
                .as_ref()
                .filter(|_| self.edge_format_level >= EDGE_FORMAT_LEVEL_KDF_BLOCK);
            self.export_snapshot_bytes_encrypted_inner(enc_key.0.as_ref(), kdf)
        } else {
            self.to_plaintext_bytes_inner(false)
        }
    }

    /// Convenience alias for `to_bytes()`.
    pub fn to_snapshot_bytes(&self) -> Result<Vec<u8>> {
        self.to_bytes()
    }

    /// Serialize the database into an authenticated `TEDE` v1 XChaCha20-Poly1305 snapshot
    /// encrypted under the supplied 256-bit `key` (without mutating `self`).
    ///
    /// Wire format:
    /// `[b"TEDE" (4B)][version: u16 LE = 1][flags: u16 LE = 0][nonce: 24B][xchacha20_poly1305(inner_tedg, aad = header[0..32])]`
    ///
    /// This export never writes a KDF block, whatever the edge format level.
    pub fn export_snapshot_bytes_encrypted(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
        self.export_snapshot_bytes_encrypted_inner(key, None)
    }

    // With `kdf`, sets `EDGE_ENCRYPTED_FLAG_KDF_BLOCK` and appends the KDF block after the
    // 32-byte header; the AEAD additional data is the whole header including the block.
    // Without it, the output is the `TEDE` v1 layout documented above, byte for byte.
    fn export_snapshot_bytes_encrypted_inner(
        &self,
        key: &[u8; 32],
        kdf: Option<&EdgeKdfParams>,
    ) -> Result<Vec<u8>> {
        let mut inner = self.to_plaintext_bytes_inner(true)?;
        let flags = if kdf.is_some() {
            EDGE_ENCRYPTED_FLAG_KDF_BLOCK
        } else {
            0u16
        };
        let mut hdr = Vec::with_capacity(
            EDGE_ENCRYPTED_HEADER_BYTES + EDGE_KDF_BLOCK_FIXED_BYTES + EDGE_KDF_MAX_SALT_LEN,
        );
        hdr.extend_from_slice(&EDGE_ENCRYPTED_MAGIC);
        hdr.extend_from_slice(&EDGE_ENCRYPTED_VERSION.to_le_bytes());
        hdr.extend_from_slice(&flags.to_le_bytes());

        let nonce = match xchacha20::generate_nonce_24_with_context(
            Some(key),
            &hdr[0..8],
            self.wal_encryption_epoch,
        ) {
            Ok(n) => n,
            Err(e) => {
                xchacha20::zeroize_bytes(&mut inner);
                return Err(e);
            }
        };
        hdr.extend_from_slice(&nonce);
        if let Some(kdf) = kdf {
            kdf.encode_block(&mut hdr);
        }

        let ct_and_tag = xchacha20::xchacha20_poly1305_encrypt(key, &nonce, &hdr, &inner);
        xchacha20::zeroize_bytes(&mut inner);

        let mut out = hdr;
        out.reserve(ct_and_tag.len());
        out.extend_from_slice(&ct_and_tag);
        Ok(out)
    }

    #[inline(never)]
    fn to_plaintext_raw(
        &self,
        zeroize_sensitive: bool,
        out_digest: Option<&mut [u8; 16]>,
    ) -> Result<Vec<u8>> {
        let mut samples = 0u64;
        for f in &self.sensor_frames {
            samples += f.dim as u64;
        }
        if samples > MAX_SNAPSHOT_SENSOR_SAMPLES as u64 || samples * 4 != self.sensor_logical_bytes {
            return Err(too_large("snapshot sensor samples exceed safety cap"));
        }
        let mut raw = Vec::with_capacity(4096);

        // Header counters
        v_enc(self.next_seq, &mut raw);
        raw.push(u8::from(self.store_exact_f32));
        v_enc(self.max_sensor_frames as u64, &mut raw);
        v_enc(self.total_conversations, &mut raw);
        v_enc(self.total_turns_ingested, &mut raw);
        v_enc(self.reused_prefix_turns, &mut raw);
        v_enc(self.merkle_logical_bytes, &mut raw);
        v_enc(self.merkle_physical_bytes, &mut raw);
        v_enc(self.frame_logical_bytes, &mut raw);
        v_enc(self.frame_stored_bytes, &mut raw);

        // 1. StringPool (skip index 0 empty string)
        write_count(self.strings.strings.len(), &mut raw)?;
        v_enc(self.strings.total_refs, &mut raw);
        v_enc(self.strings.logical_bytes, &mut raw);
        for s in &self.strings.strings {
            write_str(&mut raw, s);
        }

        // 2. ChunkPool: chunks + blobs (deterministic sorted order)
        v_enc(self.chunks.total_chunk_refs, &mut raw);
        v_enc(self.chunks.logical_bytes, &mut raw);
        let chunk_keys = self.chunks.chunks.sorted_keys();
        write_count(chunk_keys.len(), &mut raw)?;
        for k in chunk_keys {
            let c = &self.chunks.chunks[k];
            write_hash(&mut raw, k);
            v_enc(c.raw_len as u64, &mut raw);
            v_enc(c.ref_count, &mut raw);
            write_bytes(&mut raw, &c.compressed);
        }

        let blob_keys = self.chunks.blobs.sorted_keys();
        write_count(blob_keys.len(), &mut raw)?;
        for k in blob_keys {
            let b = &self.chunks.blobs[k];
            write_hash(&mut raw, k);
            v_enc(b.raw_len, &mut raw);
            v_enc(b.ref_count, &mut raw);
            write_count(b.chunk_hashes.len(), &mut raw)?;
            for ch in &b.chunk_hashes {
                write_hash(&mut raw, ch);
            }
        }

        // 3. VectorPool (sorted by hash)
        v_enc(self.vector_pool.total_refs, &mut raw);
        v_enc(self.vector_pool.logical_bytes, &mut raw);
        let vec_keys = self.vector_pool.vectors.sorted_keys();
        write_count(vec_keys.len(), &mut raw)?;
        for k in vec_keys {
            let sv = &self.vector_pool.vectors[k];
            write_hash(&mut raw, k);
            v_enc(sv.dim as u64, &mut raw);
            write_f32(&mut raw, sv.norm);
            write_f32(&mut raw, sv.min_val);
            write_f32(&mut raw, sv.scale);
            v_enc(sv.ref_count, &mut raw);
            write_bytes(&mut raw, &sv.sq8);
            write_count(sv.sign_bits.len(), &mut raw)?;
            for &w in &sv.sign_bits {
                write_u64_le(&mut raw, w);
            }
            if let Some(ref exact) = sv.exact_f32 {
                raw.push(1u8);
                for &f in exact {
                    write_f32(&mut raw, f);
                }
            } else {
                raw.push(0u8);
            }
        }

        // 4. Merkle nodes (sorted by hash)
        let mn_keys = self.merkle_nodes.sorted_keys();
        write_count(mn_keys.len(), &mut raw)?;
        for k in mn_keys {
            let n = &self.merkle_nodes[k];
            write_hash(&mut raw, k);
            write_opt_hash(&mut raw, n.parent);
            v_enc(n.depth as u64, &mut raw);
            v_enc(n.role_id as u64, &mut raw);
            write_hash(&mut raw, &n.content_blob);
            v_enc(n.raw_len as u64, &mut raw);
            v_enc(n.token_est as u64, &mut raw);
            v_enc(n.ref_count, &mut raw);
        }

        // 5. Cache-bust cliffs & trace_last_kv
        write_count(self.cache_bust_cliffs.len(), &mut raw)?;
        for c in &self.cache_bust_cliffs {
            write_str(&mut raw, &c.trace_id);
            write_str(&mut raw, &c.span_id);
            v_enc(c.turn_index as u64, &mut raw);
            v_enc(c.total_turns as u64, &mut raw);
            write_f64(&mut raw, c.previous_reuse_ratio);
            write_f64(&mut raw, c.current_reuse_ratio);
            v_enc(c.busted_tokens_est, &mut raw);
        }
        write_count(self.trace_last_kv.len(), &mut raw)?;
        for (k, turns, ratio) in &self.trace_last_kv {
            write_str(&mut raw, k);
            v_enc(*turns as u64, &mut raw);
            write_f64(&mut raw, *ratio);
        }

        // 6. Spans
        write_count(self.spans.len(), &mut raw)?;
        for s in &self.spans {
            write_str(&mut raw, &s.span_id);
            v_enc(s.trace_id_str as u64, &mut raw);
            write_opt_str(&mut raw, s.parent_span_id.as_deref());
            v_enc(s.name_id as u64, &mut raw);
            v_enc(s.kind_id as u64, &mut raw);
            write_opt_u32(&mut raw, s.model_id);
            write_opt_u32(&mut raw, s.tool_name_id);
            write_opt_hash(&mut raw, s.tool_args_blob);
            write_opt_hash(&mut raw, s.tool_result_blob);
            v_enc(s.status_id as u64, &mut raw);
            write_opt_hash(&mut raw, s.error_blob);
            v_enc(s.timestamp_ms, &mut raw);
            write_f64(&mut raw, s.latency_ms);
            v_enc(s.input_tokens, &mut raw);
            v_enc(s.output_tokens, &mut raw);
            write_f64(&mut raw, s.cost_usd);
            write_opt_hash(&mut raw, s.prompt_head_hash);
            write_opt_hash(&mut raw, s.output_blob);
            write_opt_hash(&mut raw, s.attrs_blob);
        }

        // 7. Vectors (sorted by id for deterministic snapshots)
        let vdoc_keys = self.vectors.sorted_str_keys();
        write_count(vdoc_keys.len(), &mut raw)?;
        for vk in vdoc_keys {
            let v = &self.vectors[vk];
            write_str(&mut raw, &v.id);
            v_enc(v.namespace_id as u64, &mut raw);
            write_hash(&mut raw, &v.vec_hash);
            write_opt_hash(&mut raw, v.text_blob);
            write_opt_hash(&mut raw, v.metadata_blob);
        }

        // 8. Memories & edges (sorted by id for deterministic snapshots)
        let mem_keys = self.memories.sorted_str_keys();
        write_count(mem_keys.len(), &mut raw)?;
        for mk in mem_keys {
            let m = &self.memories[mk];
            write_str(&mut raw, &m.id);
            v_enc(m.user_id_str as u64, &mut raw);
            write_hash(&mut raw, &m.content_blob);
            write_opt_hash(&mut raw, m.vec_hash);
            v_enc(m.valid_from_ms, &mut raw);
            if let Some(vu) = m.valid_until_ms {
                raw.push(1u8);
                v_enc(vu, &mut raw);
            } else {
                raw.push(0u8);
            }
            v_enc(m.ingested_at_ms, &mut raw);
            write_f32(&mut raw, m.importance);
        }
        write_count(self.memory_edges.len(), &mut raw)?;
        for e in &self.memory_edges {
            write_str(&mut raw, &e.from_id);
            v_enc(e.relation_id as u64, &mut raw);
            write_str(&mut raw, &e.to_id);
        }

        // 9. Frames (sorted by hash)
        let f_keys = self.frames.sorted_keys();
        write_count(f_keys.len(), &mut raw)?;
        for k in f_keys {
            let f = &self.frames[k];
            write_hash(&mut raw, k);
            v_enc(f.raw_len as u64, &mut raw);
            v_enc(f.width as u64, &mut raw);
            v_enc(f.height as u64, &mut raw);
            v_enc(f.format_id as u64, &mut raw);
            v_enc(f.ref_count, &mut raw);
            match f.encoding {
                FrameEncoding::Full { blob_hash } => {
                    raw.push(0u8);
                    write_hash(&mut raw, &blob_hash);
                }
                FrameEncoding::XorDelta {
                    base_hash,
                    delta_blob,
                    chain_depth,
                } => {
                    raw.push(1u8);
                    write_hash(&mut raw, &base_hash);
                    write_hash(&mut raw, &delta_blob);
                    v_enc(chain_depth as u64, &mut raw);
                }
            }
        }

        // 10. Sensor frames
        write_count(self.sensor_frames.len(), &mut raw)?;
        for sf in &self.sensor_frames {
            v_enc(sf.episode_id_str as u64, &mut raw);
            v_enc(sf.modality_id as u64, &mut raw);
            v_enc(sf.timestamp_ms, &mut raw);
            v_enc(sf.dim as u64, &mut raw);
            raw.push(u8::from(sf.is_keyframe));
            write_f32(&mut raw, sf.mean);
            write_f32(&mut raw, sf.min_val);
            write_f32(&mut raw, sf.max_val);
            write_bytes(&mut raw, &sf.encoded);
        }

        // 11. Checkpoint WAL watermark
        v_enc(self.checkpoint_wal_seq.max(self.wal_seq), &mut raw);
        // 12. Encrypted WAL epoch watermark (optional trailing v2 field; emitted only when
        // encrypted or when compaction/recorder/pairing follows so legacy v2 snapshots stay identical).
        let has_compaction = self.compaction_ledger.turn_count() > 0
            || self.compaction_ledger.edge_count() > 0
            || !self.compaction_ledger.trace_owners().is_empty();
        #[cfg(not(target_arch = "wasm32"))]
        let has_recorder = self.flight_recorder.has_durable_state();
        #[cfg(target_arch = "wasm32")]
        let has_recorder = false;
        let wrote_12 = self.wal_encryption_epoch > 0 || has_compaction || has_recorder;
        if wrote_12 {
            v_enc(self.wal_encryption_epoch, &mut raw);
        }
        // 13. Optional trailing EdgeCompactionLedger (`TECL` CRC32C binary)
        let mut wrote_13 = false;
        if has_compaction {
            let mut tecl = self.compaction_ledger.encode_binary()?;
            write_bytes(&mut raw, &tecl);
            if zeroize_sensitive {
                xchacha20::zeroize_bytes(&mut tecl);
            }
            wrote_13 = true;
        }

        // 14. Persist sealed, unacknowledged clips and policy state. The
        // rolling ring and partially recorded windows stay memory-only.
        #[cfg(not(target_arch = "wasm32"))]
        if has_recorder {
            if !has_compaction {
                v_enc(0, &mut raw);
                wrote_13 = true;
            }
            let mut state = self.flight_recorder.encode_state(None, zeroize_sensitive)?;
            write_bytes(&mut raw, &state);
            if zeroize_sensitive {
                xchacha20::zeroize_bytes(&mut state);
            }
        }
        if let Some(out) = out_digest {
            let h = blake3::hash(&raw);
            out.copy_from_slice(&h[..16]);
        }

        // 15. Optional plaintext WAL pairing metadata (edge format level >= 2 only):
        // (wal_db_id, wal_plain_epoch, pair_flags [, wal_base_epoch, wal_base_ckpt_seq, wal_base_digest[16]])
        let has_wal_pair = !zeroize_sensitive
            && self.encryption_key.is_none()
            && self.edge_format_level >= EDGE_FORMAT_LEVEL_WAL_PAIRING
            && self.wal_pair.persist_db_id
            && self.wal_pair.db_id != 0;
        if has_wal_pair {
            if !wrote_12 {
                v_enc(0, &mut raw);
            }
            if !wrote_13 {
                v_enc(0, &mut raw);
            }
            if !has_recorder {
                v_enc(0, &mut raw);
            }
            v_enc(self.wal_pair.db_id, &mut raw);
            v_enc(self.wal_pair.plain_epoch, &mut raw);
            let mid_wal = self.wal_pair.base_digest_set
                && (self.wal_frames_since_checkpoint > 0 || self.wal_pair.mid_snap_active);
            if mid_wal {
                v_enc(1, &mut raw);
                v_enc(self.wal_pair.base_epoch, &mut raw);
                v_enc(self.wal_pair.base_ckpt_seq, &mut raw);
                raw.extend_from_slice(&self.wal_pair.base_digest);
            } else {
                v_enc(0, &mut raw);
            }
        }
        if raw.len() > MAX_EDGE_SNAPSHOT_BYTES {
            if zeroize_sensitive {
                xchacha20::zeroize_bytes(&mut raw);
            }
            return Err(too_large("edge snapshot raw size exceeds byte limit"));
        }
        Ok(raw)
    }

    #[inline(never)]
    fn to_plaintext_bytes_inner(&self, zeroize_sensitive: bool) -> Result<Vec<u8>> {
        let mut raw = self.to_plaintext_raw(zeroize_sensitive, None)?;
        let raw_len = raw.len();
        let mut compressed = lz4::compress(&raw);
        if zeroize_sensitive {
            xchacha20::zeroize_bytes(&mut raw);
        }
        let crc = crc32c(&compressed);

        let mut out = Vec::with_capacity(14 + compressed.len());
        out.extend_from_slice(&EDGE_MAGIC);
        out.push(EDGE_VERSION);
        out.push(EDGE_FLAG_LZ4);
        out.extend_from_slice(&(raw_len as u32).to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&compressed);
        if zeroize_sensitive {
            xchacha20::zeroize_bytes(&mut compressed);
        }
        Ok(out)
    }

    /// Deserialize a `.tedge` binary buffer, verifying magic, version, zip-bomb cap, and CRC32C
    /// BEFORE decompressing. The derived full-text index is built on the first text query.
    ///
    /// Fails closed with `DbError::PermissionDenied` if `bytes` is an encrypted `TEDE` snapshot
    /// (use `from_snapshot_bytes_with_key` to decrypt).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_snapshot_bytes_with_key(bytes, None)
    }

    /// Convenience alias for `from_bytes()`.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes(bytes)
    }

    /// Deserialize a plaintext (`TEDG` v1/v2) or XChaCha20-Poly1305 encrypted (`TEDE` v1)
    /// `.tedge` snapshot buffer.
    ///
    /// - Encrypted `TEDE` with `key = None` -> **FAIL CLOSED** (`DbError::PermissionDenied`).
    /// - Encrypted `TEDE` with wrong key / tampered header, nonce, ciphertext, or tag -> **FAIL CLOSED** (`DbError::Corruption`).
    /// - Plaintext `TEDG` with `key = Some(_)` -> **FAIL CLOSED** (`DbError::PermissionDenied`, blocks downgrade).
    /// - Plaintext `TEDG` with `key = None` -> 100% backward compatible v1/v2 decode.
    /// - Encrypted `TEDE` with a KDF block (edge format level 2) -> the block is bounds-checked
    ///   and authenticated with the header; the returned handle keeps it and writes at level 2.
    pub fn from_snapshot_bytes_with_key(bytes: &[u8], mut key: Option<[u8; 32]>) -> Result<Self> {
        let res = Self::from_snapshot_bytes_with_key_inner(bytes, key.as_ref());
        if let Some(ref mut k) = key {
            xchacha20::zeroize_bytes(k);
        }
        res
    }

    /// Restore an encrypted snapshot written at edge format level 2 using only the passphrase:
    /// the salt and round count come from the snapshot's KDF block. The KDF id, round count and
    /// salt length are checked against fixed bounds before any key derivation. A snapshot
    /// without a KDF block is refused with `InvalidArgument`; derive its key from the
    /// application's salt and use [`Self::from_snapshot_bytes_with_key`]. A wrong passphrase or
    /// a changed block fails closed with `Corruption`.
    pub fn from_snapshot_bytes_with_passphrase(bytes: &[u8], passphrase: &str) -> Result<Self> {
        if passphrase.is_empty() {
            return Err(inv_arg("encryption passphrase must not be empty"));
        }
        if bytes.len() < EDGE_ENCRYPTED_HEADER_BYTES || bytes[0..4] != EDGE_ENCRYPTED_MAGIC {
            return Err(inv_arg("passphrase open needs an encrypted .tedge snapshot"));
        }
        if le_u16(bytes, 4) != EDGE_ENCRYPTED_VERSION {
            return Err(corrupt("unsupported encrypted .tedge TEDE version"));
        }
        if le_u16(bytes, 6) != EDGE_ENCRYPTED_FLAG_KDF_BLOCK {
            return Err(inv_arg(
                "encrypted .tedge snapshot has no KDF block; open it with the key derived from the application's salt",
            ));
        }
        // The keyed reader's size checks, run here before the costly key derivation.
        let max_len = MAX_EDGE_SNAPSHOT_BYTES + 1024 + EDGE_ENCRYPTED_HEADER_BYTES + xchacha20::TAG_LEN;
        if bytes.len() > max_len {
            return Err(too_large("encrypted .tedge snapshot exceeds safety cap"));
        }
        let (kdf, block_len) = EdgeKdfParams::parse_block(&bytes[EDGE_ENCRYPTED_HEADER_BYTES..])?;
        if bytes.len() < EDGE_ENCRYPTED_HEADER_BYTES + block_len + xchacha20::TAG_LEN {
            return Err(corrupt("truncated encrypted TEDE .tedge snapshot"));
        }
        let mut key =
            xchacha20::derive_edge_key_from_passphrase(passphrase.as_bytes(), &kdf.salt, kdf.rounds);
        let res = Self::from_snapshot_bytes_with_key(bytes, Some(key));
        xchacha20::zeroize_bytes(&mut key);
        res
    }

    fn from_snapshot_bytes_with_key_inner(
        bytes: &[u8],
        key: Option<&[u8; 32]>,
    ) -> Result<Self> {
        if bytes.len() >= 4 && bytes[0..4] == EDGE_ENCRYPTED_MAGIC {
            let Some(k) = key else {
                return Err(perm_denied("encrypted .tedge snapshot requires encryption key"));
            };
            let min_len = EDGE_ENCRYPTED_HEADER_BYTES + xchacha20::TAG_LEN;
            if bytes.len() < min_len {
                return Err(corrupt("truncated encrypted TEDE .tedge snapshot"));
            }
            let max_len = MAX_EDGE_SNAPSHOT_BYTES + 1024 + EDGE_ENCRYPTED_HEADER_BYTES + xchacha20::TAG_LEN;
            if bytes.len() > max_len {
                return Err(too_large("encrypted .tedge snapshot exceeds safety cap"));
            }
            if le_u16(bytes, 4) != EDGE_ENCRYPTED_VERSION {
                return Err(corrupt("unsupported encrypted .tedge TEDE version"));
            }
            let flags = le_u16(bytes, 6);
            let (kdf, header_len) = match flags {
                0 => (None, EDGE_ENCRYPTED_HEADER_BYTES),
                EDGE_ENCRYPTED_FLAG_KDF_BLOCK => {
                    let (params, block_len) =
                        EdgeKdfParams::parse_block(&bytes[EDGE_ENCRYPTED_HEADER_BYTES..])?;
                    (Some(params), EDGE_ENCRYPTED_HEADER_BYTES + block_len)
                }
                _ => return Err(corrupt("unsupported encrypted .tedge TEDE flags")),
            };
            if bytes.len() < header_len + xchacha20::TAG_LEN {
                return Err(corrupt("truncated encrypted TEDE .tedge snapshot"));
            }
            // The KDF block, when present, is authenticated as part of the header.
            let aad = &bytes[0..header_len];
            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&bytes[8..32]);
            let ct_and_tag = &bytes[header_len..];

            let mut inner = xchacha20::xchacha20_poly1305_decrypt(k, &nonce, aad, ct_and_tag)?;
            let parsed = Self::from_plaintext_bytes_inner(&inner, true);
            xchacha20::zeroize_bytes(&mut inner);
            let mut db = parsed?;
            let persisted_epoch = db.wal_encryption_epoch;
            db.flight_recorder
                .rotate_encryption_key(Some(FlightEncryptionKey::from_bytes(*k)));
            db.encryption_key = Some(EdgeEncryptionKey(Box::new(*k)));
            db.wal_encryption_epoch = if persisted_epoch > 0 { persisted_epoch } else { 1 };
            // A snapshot written with a KDF block keeps it when this handle saves again.
            if kdf.is_some() {
                db.edge_format_level = EDGE_FORMAT_LEVEL_KDF_BLOCK;
            }
            db.edge_kdf = kdf;
            return Ok(db);
        }

        if bytes.len() >= 4 && bytes[0..4] == EDGE_MAGIC && key.is_some() {
            return Err(perm_denied("plaintext .tedge snapshot rejected when encryption key is required"));
        }

        Self::from_plaintext_bytes_inner(bytes, false)
    }

    #[inline(never)]
    fn from_plaintext_bytes_inner(bytes: &[u8], zeroize_sensitive: bool) -> Result<Self> {
        struct SensitiveCowGuard<'a> {
            data: Cow<'a, [u8]>,
            zeroize: bool,
        }
        impl Drop for SensitiveCowGuard<'_> {
            fn drop(&mut self) {
                if self.zeroize
                    && let Cow::Owned(ref mut buf) = self.data
                {
                    xchacha20::zeroize_bytes(buf);
                }
            }
        }

        if bytes.len() < 14 {
            return Err(corrupt("truncated .tedge snapshot header"));
        }
        if bytes[0..4] != EDGE_MAGIC {
            return Err(corrupt("invalid .tedge magic bytes"));
        }
        let version = bytes[4];
        if version != 1 && version != EDGE_VERSION {
            return Err(corrupt("unsupported .tedge version"));
        }
        let flags = bytes[5];
        let raw_len = le_u32(bytes, 6) as usize;
        if raw_len > MAX_EDGE_SNAPSHOT_BYTES {
            return Err(too_large(".tedge declared raw length exceeds safety limit"));
        }
        let expected_crc = le_u32(bytes, 10);
        let body = &bytes[14..];
        let actual_crc = crc32c(body);
        if actual_crc != expected_crc {
            return Err(corrupt(".tedge CRC32C mismatch"));
        }

        let raw_guard = SensitiveCowGuard {
            data: if (flags & EDGE_FLAG_LZ4) != 0 {
                Cow::Owned(lz4::decompress_bounded(body, raw_len)?)
            } else {
                if body.len() != raw_len {
                    return Err(corrupt(".tedge uncompressed length mismatch"));
                }
                Cow::Borrowed(body)
            },
            zeroize: zeroize_sensitive,
        };
        let raw: &[u8] = &raw_guard.data;
        if raw.len() != raw_len {
            return Err(corrupt(".tedge decompressed length mismatch"));
        }

        let mut pos = 0usize;
        let mut db = Self::new();

        db.next_seq = v_dec(raw, &mut pos)?;
        db.store_exact_f32 = read_u8(raw, &mut pos)? != 0;
        db.max_sensor_frames = usize::try_from(v_dec(raw, &mut pos)?)
            .unwrap_or(DEFAULT_MAX_SENSOR_FRAMES).min(MAX_SECTION_ITEMS);
        db.total_conversations = v_dec(raw, &mut pos)?;
        db.total_turns_ingested = v_dec(raw, &mut pos)?;
        db.reused_prefix_turns = v_dec(raw, &mut pos)?;
        db.merkle_logical_bytes = v_dec(raw, &mut pos)?;
        db.merkle_physical_bytes = v_dec(raw, &mut pos)?;
        db.frame_logical_bytes = v_dec(raw, &mut pos)?;
        db.frame_stored_bytes = v_dec(raw, &mut pos)?;

        // 1. StringPool
        let str_count = read_count(raw, &mut pos)?;
        let str_total_refs = v_dec(raw, &mut pos)?;
        let str_logical = v_dec(raw, &mut pos)?;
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
            lookup.insert(s.clone(), i);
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
        db.chunks.total_chunk_refs = v_dec(raw, &mut pos)?;
        db.chunks.logical_bytes = v_dec(raw, &mut pos)?;
        let chunk_count = read_count(raw, &mut pos)?;
        for _ in 0..chunk_count {
            let h = read_hash(raw, &mut pos)?;
            let c_raw_len_u64 = v_dec(raw, &mut pos)?;
            if c_raw_len_u64 > MAX_STORED_CHUNK_RAW_BYTES as u64 {
                return Err(corrupt("chunk raw_len exceeds safety cap"));
            }
            let c_raw_len = c_raw_len_u64 as u32;
            let ref_count = v_dec(raw, &mut pos)?;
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
            let b_raw_len = v_dec(raw, &mut pos)?;
            if b_raw_len > MAX_EDGE_SNAPSHOT_BYTES as u64 {
                return Err(too_large("blob declared raw_len exceeds safety limit"));
            }
            let ref_count = v_dec(raw, &mut pos)?;
            let ch_cnt = read_count(raw, &mut pos)?;
            let mut chunk_hashes = Vec::with_capacity(
                ch_cnt
                    .min(raw.len().saturating_sub(pos) / 32)
                    .min(MAX_INITIAL_CAPACITY),
            );
            let mut sum_raw_len: u64 = 0;
            for _ in 0..ch_cnt {
                let ch = read_hash(raw, &mut pos)?;
                let chunk = db
                    .chunks
                    .chunks
                    .get(&ch)
                    .ok_or_else(|| corrupt("blob references missing chunk"))?;
                sum_raw_len = sum_raw_len
                    .checked_add(chunk.raw_len as u64)
                    .ok_or_else(|| too_large("blob chunk sum overflowed u64"))?;
                if sum_raw_len > MAX_EDGE_SNAPSHOT_BYTES as u64 {
                    return Err(too_large("blob expanded size exceeds safety limit"));
                }
                chunk_hashes.push(ch);
            }
            if sum_raw_len != b_raw_len {
                return Err(corrupt("blob declared raw_len mismatch"));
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
        db.vector_pool.total_refs = v_dec(raw, &mut pos)?;
        db.vector_pool.logical_bytes = v_dec(raw, &mut pos)?;
        let vp_count = read_count(raw, &mut pos)?;
        for _ in 0..vp_count {
            let h = read_hash(raw, &mut pos)?;
            let dim = v_dec(raw, &mut pos)? as u32;
            let norm = read_f32(raw, &mut pos)?;
            let min_val = read_f32(raw, &mut pos)?;
            let scale = read_f32(raw, &mut pos)?;
            let ref_count = v_dec(raw, &mut pos)?;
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
            let rabitq4 = if let Some(ref ex) = exact_f32
                && ex.len() == dim as usize
            {
                RabitQ4Code::encode(ex, norm)
            } else if sq8.len() == dim as usize {
                let decoded: Vec<f32> = sq8
                    .iter()
                    .map(|&q| decode_sq8(min_val, scale, q))
                    .collect();
                RabitQ4Code::encode(&decoded, norm)
            } else {
                RabitQ4Code::default()
            };
            let sv = StoredVector {
                dim,
                norm,
                min_val,
                scale,
                sq8,
                sign_bits,
                rabitq4,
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
            let depth = v_dec(raw, &mut pos)? as u32;
            let role_id = v_dec(raw, &mut pos)? as u32;
            let content_blob = read_hash(raw, &mut pos)?;
            let n_raw_len = v_dec(raw, &mut pos)? as u32;
            let token_est = v_dec(raw, &mut pos)? as u32;
            let ref_count = v_dec(raw, &mut pos)?;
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
                turn_index: v_dec(raw, &mut pos)? as usize,
                total_turns: v_dec(raw, &mut pos)? as usize,
                previous_reuse_ratio: read_f64(raw, &mut pos)?,
                current_reuse_ratio: read_f64(raw, &mut pos)?,
                busted_tokens_est: v_dec(raw, &mut pos)?,
            });
        }
        let kv_count = read_count(raw, &mut pos)?;
        for _ in 0..kv_count {
            let tid = read_str(raw, &mut pos)?;
            let turns = v_dec(raw, &mut pos)? as usize;
            let ratio = read_f64(raw, &mut pos)?;
            match db
                .trace_last_kv
                .binary_search_by(|(k, _, _)| k.as_str().cmp(tid.as_str()))
            {
                Ok(idx) => {
                    db.trace_last_kv[idx].1 = turns;
                    db.trace_last_kv[idx].2 = ratio;
                }
                Err(idx) => db.trace_last_kv.insert(idx, (tid, turns, ratio)),
            }
        }

        // Check references on open without decompressing each distinct text recipe.
        let require_blob = |hash: &[u8; 32]| -> Result<()> {
            if !db.chunks.blobs.contains_key(hash) {
                return Err(corrupt("indexed field references missing blob"));
            }
            Ok(())
        };

        // 6. Spans
        let span_count = read_count(raw, &mut pos)?;
        for idx in 0..span_count {
            let span_id = read_str(raw, &mut pos)?;
            let trace_id_str = v_dec(raw, &mut pos)? as u32;
            let parent_span_id = read_opt_str(raw, &mut pos)?;
            let name_id = v_dec(raw, &mut pos)? as u32;
            let kind_id = v_dec(raw, &mut pos)? as u32;
            let model_id = read_opt_u32(raw, &mut pos)?;
            let tool_name_id = read_opt_u32(raw, &mut pos)?;
            let tool_args_blob = read_opt_hash(raw, &mut pos)?;
            let tool_result_blob = read_opt_hash(raw, &mut pos)?;
            let status_id = v_dec(raw, &mut pos)? as u32;
            let error_blob = read_opt_hash(raw, &mut pos)?;
            let timestamp_ms = v_dec(raw, &mut pos)?;
            let latency_ms = read_f64(raw, &mut pos)?;
            let input_tokens = v_dec(raw, &mut pos)?;
            let output_tokens = v_dec(raw, &mut pos)?;
            let cost_usd = read_f64(raw, &mut pos)?;
            let prompt_head_hash = read_opt_hash(raw, &mut pos)?;
            let output_blob = read_opt_hash(raw, &mut pos)?;
            let attrs_blob = read_opt_hash(raw, &mut pos)?;

            let trace_str = db.strings.resolve(trace_id_str).to_string();
            db.trace_spans.get_or_insert_default(trace_str).push(idx);

            let head = prompt_head_hash
                .and_then(|h| db.merkle_nodes.get(&h))
                .map(|n| n.content_blob);
            for h in &[error_blob, output_blob, tool_result_blob, head] {
                if let Some(hash) = *h {
                    require_blob(&hash)?;
                }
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
            let namespace_id = v_dec(raw, &mut pos)? as u32;
            let vec_hash = read_hash(raw, &mut pos)?;
            let text_blob = read_opt_hash(raw, &mut pos)?;
            let metadata_blob = read_opt_hash(raw, &mut pos)?;
            if let Some(hash) = text_blob {
                require_blob(&hash)?;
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
            let user_id_str = v_dec(raw, &mut pos)? as u32;
            let content_blob = read_hash(raw, &mut pos)?;
            let vec_hash = read_opt_hash(raw, &mut pos)?;
            let valid_from_ms = v_dec(raw, &mut pos)?;
            let valid_until_ms = if read_u8(raw, &mut pos)? != 0 {
                Some(v_dec(raw, &mut pos)?)
            } else {
                None
            };
            let ingested_at_ms = v_dec(raw, &mut pos)?;
            db.memory_clock_ms = db.memory_clock_ms.max(ingested_at_ms);
            let importance = read_f32(raw, &mut pos)?;
            require_blob(&content_blob)?;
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
            let relation_id = v_dec(raw, &mut pos)? as u32;
            let to_id = read_str(raw, &mut pos)?;
            db.memory_edge_index.insert(sync_page::edge_hash(
                &from_id, db.strings.resolve(relation_id), &to_id,
            ));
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
            let f_raw_len = v_dec(raw, &mut pos)? as u32;
            let width = v_dec(raw, &mut pos)? as u32;
            let height = v_dec(raw, &mut pos)? as u32;
            let format_id = v_dec(raw, &mut pos)? as u32;
            let ref_count = v_dec(raw, &mut pos)?;
            let enc_tag = read_u8(raw, &mut pos)?;
            let encoding = match enc_tag {
                0 => FrameEncoding::Full {
                    blob_hash: read_hash(raw, &mut pos)?,
                },
                1 => FrameEncoding::XorDelta {
                    base_hash: read_hash(raw, &mut pos)?,
                    delta_blob: read_hash(raw, &mut pos)?,
                    chain_depth: v_dec(raw, &mut pos)? as u16,
                },
                _ => return Err(corrupt("unknown frame encoding")),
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
        let mut replay_state = SensorStateMap::default();

        for _ in 0..sf_count {
            let episode_id_str = v_dec(raw, &mut pos)? as u32;
            let modality_id = v_dec(raw, &mut pos)? as u32;
            let timestamp_ms = v_dec(raw, &mut pos)?;
            let dim_u64 = v_dec(raw, &mut pos)?;
            let dim_usize = usize::try_from(dim_u64)
                .map_err(|_| corrupt("sensor dim overflow"))?;
            let dim = u32::try_from(dim_u64)
                .map_err(|_| corrupt("sensor dim exceeds u32"))?;
            if dim_usize > MAX_SNAPSHOT_SENSOR_SAMPLES {
                return Err(too_large("snapshot sensor samples exceed safety cap"));
            }
            let mut is_keyframe = read_u8(raw, &mut pos)? != 0;
            let mean = read_f32(raw, &mut pos)?;
            let min_val = read_f32(raw, &mut pos)?;
            let max_val = read_f32(raw, &mut pos)?;
            let mut encoded = read_bytes(raw, &mut pos)?;
            let key = SensorStateMap::key(episode_id_str, modality_id);
            let prev_entry = replay_state.get(key);
            let retained_for_stream = prev_entry.map_or(0, |(_, c)| c);
            let vals = decode_sensor_values(
                is_keyframe,
                dim_usize,
                &encoded,
                prev_entry.map(|(v, _)| v),
            )?;
            if !is_keyframe && retained_for_stream == 0 {
                let (_, raw_kf) = encode_sensor_values(&vals, None);
                is_keyframe = true;
                encoded = raw_kf;
            }
            replay_state.insert(key, vals.clone(), retained_for_stream + 1);
            let since_kf = if is_keyframe {
                0
            } else {
                db.sensor_last_state.get(key).map_or(0, |(_, c)| c + 1)
            };
            db.sensor_last_state.insert(key, vals, since_kf);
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
            // v1/v2 writers did not bound cumulative samples. Decode before trimming so
            // a surviving delta can be promoted even when its only ancestor is evicted.
            while !db.sensor_frames.is_empty()
                && (db.sensor_frames.len() > db.max_sensor_frames
                    || db.sensor_logical_bytes / 4 > MAX_SNAPSHOT_SENSOR_SAMPLES as u64)
            {
                let evicted_key = SensorStateMap::key(
                    db.sensor_frames[0].episode_id_str,
                    db.sensor_frames[0].modality_id,
                );
                db.evict_oldest_sensor_frame();
                replay_state.dec_count(evicted_key);
                db.sensor_frames_trimmed_on_load += 1;
            }
        }

        // 11. Checkpoint WAL watermark (v2; v1 defaults to 0)
        let mut hash_end = raw.len();
        if version >= 2 {
            let ckpt_seq = v_dec(raw, &mut pos)?;
            db.checkpoint_wal_seq = ckpt_seq;
            db.wal_seq = ckpt_seq;
            hash_end = pos;
            // 12. Optional persisted WAL encryption epoch (present on encrypted snapshots or when compaction/pairing follows)
            if pos < raw.len() {
                let enc_epoch = v_dec(raw, &mut pos)?;
                db.wal_encryption_epoch = enc_epoch;
                if enc_epoch > 0 {
                    hash_end = pos;
                }
            }
            // 13. Optional persisted EdgeCompactionLedger (`TECL` CRC32C binary, zero-copy bounded borrow)
            if pos < raw.len() {
                let tecl_len_u64 = v_dec(raw, &mut pos)?;
                let tecl_len = usize::try_from(tecl_len_u64)
                    .map_err(|_| corrupt("TECL length exceeds usize"))?;
                if tecl_len > EDGE_MAX_LEDGER_BYTES {
                    return Err(too_large("TECL section exceeds EDGE_MAX_LEDGER_BYTES"));
                }
                let tecl_slice = read_exact_slice(raw, &mut pos, tecl_len)?;
                if !tecl_slice.is_empty() {
                    db.compaction_ledger = EdgeCompactionLedger::decode_binary(tecl_slice)?;
                    hash_end = pos;
                }
            }
            if pos < raw.len() {
                let len = usize::try_from(v_dec(raw, &mut pos)?)
                    .map_err(|_| corrupt("invalid recorder length"))?;
                let state = read_exact_slice(raw, &mut pos, len)?;
                if !state.is_empty() {
                    hash_end = pos;
                }
                #[cfg(not(target_arch = "wasm32"))]
                if !state.is_empty() {
                    db.flight_recorder =
                        EdgeFlightRecorder::decode_state(state, None, zeroize_sensitive)?;
                    db.capacity.recorder_bytes = len as u64;
                }
                #[cfg(target_arch = "wasm32")]
                let _ = state;
            }
            // 15. Optional plaintext WAL pairing metadata (edge format level >= 2)
            if pos < raw.len() {
                db.wal_pair.db_id = v_dec(raw, &mut pos)?;
                db.wal_pair.plain_epoch = v_dec(raw, &mut pos)?;
                db.wal_pair.persist_db_id = db.wal_pair.db_id != 0;
                if db.wal_pair.persist_db_id {
                    db.edge_format_level = db.edge_format_level.max(EDGE_FORMAT_LEVEL_WAL_PAIRING);
                }
                if pos < raw.len() {
                    let pair_flags = v_dec(raw, &mut pos)?;
                    if pair_flags & !1u64 != 0 {
                        return Err(corrupt("unsupported WAL pairing flags in .tedge snapshot"));
                    }
                    if pair_flags & 1 != 0 {
                        db.wal_pair.base_epoch = v_dec(raw, &mut pos)?;
                        db.wal_pair.base_ckpt_seq = v_dec(raw, &mut pos)?;
                        let d = read_exact_slice(raw, &mut pos, 16)?;
                        db.wal_pair.base_digest.copy_from_slice(d);
                        db.wal_pair.base_digest_set = true;
                        db.wal_pair.mid_snap_active = true;
                    }
                }
            }
        }
        if pos != raw.len() {
            return Err(corrupt("trailing unexpected bytes in .tedge snapshot"));
        }
        if !zeroize_sensitive && db.edge_format_level >= EDGE_FORMAT_LEVEL_WAL_PAIRING {
            let h = blake3::hash(&raw[..hash_end]);
            let mut d = [0u8; 16];
            d.copy_from_slice(&h[..16]);
            if db.wal_pair.mid_snap_active {
                db.wal_pair.self_digest = d;
                db.wal_pair.self_digest_set = true;
            } else {
                let ep = db.wal_pair.plain_epoch;
                let ck = db.checkpoint_wal_seq;
                db.set_wal_base(d, ep, ck);
            }
        }
        db.restore_capacity();
        Ok(db)
    }

    /// Atomically save this database to a single `.tedge` file (exclusive temp -> `sync_all` -> `rename` -> parent dir `sync_all`).
    /// Refuses to replace a file owned by another persistent handle. Standalone saves
    /// release the destination lock on return but leave the `<path>.lock` file in place.
    /// On Unix the parent directory must be readable and support `fsync`. An error
    /// opening or syncing it after the rename means the new file is already visible
    /// but its directory entry is not confirmed durable.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn save_file(&self, path: impl AsRef<Path>) -> Result<usize> {
        let path = path.as_ref();
        let written = if let Some(nw) = &self.native_wal
            && fs::canonicalize(path).is_ok_and(|p| p == nw.snapshot.path)
        {
            self.install_snapshot(&nw.snapshot.path, None)?
        } else {
            let _guard = WriterLock::acquire(path)?;
            remove_stale_snapshot_temps(path);
            // Standalone exports still rename over the supplied directory entry.
            self.install_snapshot(path, None)?
        };
        #[cfg(unix)]
        sync_snapshot_parent(path)?;
        Ok(written)
    }

    // The rename is the commit point for the live handle's key, epoch and watermark.
    // Never return an error after it here; the caller must still sync the directory.
    #[cfg(not(target_arch = "wasm32"))]
    fn install_snapshot(&self, path: &Path, checkpoint_wal: Option<&Path>) -> Result<usize> {
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
        let bytes = self.to_bytes()?;
        let pid = std::process::id();
        let mut retries = 16;
        let (tmp_path, mut file) = loop {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut tmp_name = snapshot_temp_prefix(path);
            tmp_name.push(format!("{pid}.{seq}"));
            let tmp_path = path.with_file_name(tmp_name);
            match fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path) {
                Ok(file) => break (tmp_path, file),
                // An earlier process with this id can have left the name behind.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && retries > 0 => {
                    retries -= 1;
                }
                Err(e) => return Err(e.into()),
            }
        };
        let write_res = (|| -> Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            if let Some(wal) = checkpoint_wal {
                check_wal_len(fs::metadata(wal)?.len(), self.wal_bytes_since_checkpoint)?;
            }
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(bytes.len())
    }

    /// Convenience alias for `save_file()`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn save_snapshot(&self, path: impl AsRef<Path>) -> Result<usize> {
        self.save_file(path)
    }

    /// Open a `.tedge` snapshot file from disk (bounded read, rejects non-regular files & TOCTOU growth).
    /// Fails closed with `DbError::PermissionDenied` if the file is an encrypted `TEDE` snapshot.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self> {
        let bytes = read_snapshot_file_bounded(path.as_ref())?;
        Self::from_bytes(&bytes)
    }

    /// Open an encrypted (`TEDE` v1) `.tedge` snapshot file from disk using a 256-bit key.
    /// Fails closed on missing/wrong key, tampered bytes, or plaintext downgrade.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_encrypted(path: impl AsRef<Path>, mut key: [u8; 32]) -> Result<Self> {
        let bytes = match read_snapshot_file_bounded(path.as_ref()) {
            Ok(b) => b,
            Err(e) => {
                xchacha20::zeroize_bytes(&mut key);
                return Err(e);
            }
        };
        let res = Self::from_snapshot_bytes_with_key(&bytes, Some(key));
        xchacha20::zeroize_bytes(&mut key);
        res
    }

    /// Open an encrypted `.tedge` snapshot file written at edge format level 2 using only the
    /// passphrase. See [`Self::from_snapshot_bytes_with_passphrase`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_with_passphrase(path: impl AsRef<Path>, passphrase: &str) -> Result<Self> {
        let bytes = read_snapshot_file_bounded(path.as_ref())?;
        Self::from_snapshot_bytes_with_passphrase(&bytes, passphrase)
    }

    /// Export all local spans as newline-delimited JSON (NDJSON) for cloud TrajectDB sync.
    #[inline(never)]
    pub fn export_spans_ndjson(&self) -> String {
        let mut out = String::new();
        for (i, s) in self.spans.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let mut m = BTreeMap::new();
            j_str(&mut m, "span_id", &s.span_id);
            j_str(&mut m, "trace_id", self.strings.resolve(s.trace_id_str));
            j_opt_str(&mut m, "parent_span_id", &s.parent_span_id);
            j_str(&mut m, "name", self.strings.resolve(s.name_id));
            j_str(&mut m, "kind", self.strings.resolve(s.kind_id));
            if let Some(mid) = s.model_id {
                j_str(&mut m, "model", self.strings.resolve(mid));
            }
            if let Some(tid) = s.tool_name_id {
                j_str(&mut m, "tool_name", self.strings.resolve(tid));
            }
            if let Some(ta) = s.tool_args_blob
                && let Ok(txt) = self.chunks.get_string(&ta)
            {
                j_str(&mut m, "tool_args", &txt);
            }
            if let Some(tr) = s.tool_result_blob
                && let Ok(txt) = self.chunks.get_string(&tr)
            {
                j_str(&mut m, "tool_result", &txt);
            }
            j_str(&mut m, "status", self.strings.resolve(s.status_id));
            if let Some(eb) = s.error_blob
                && let Ok(txt) = self.chunks.get_string(&eb)
            {
                j_str(&mut m, "error_message", &txt);
            }
            j_int(&mut m, "timestamp_ms", s.timestamp_ms as i64);
            j_f64(&mut m, "latency_ms", s.latency_ms);
            j_int(&mut m, "input_tokens", s.input_tokens as i64);
            j_int(&mut m, "output_tokens", s.output_tokens as i64);
            j_f64(&mut m, "cost_usd", s.cost_usd);
            if let Some(ob) = s.output_blob
                && let Ok(txt) = self.chunks.get_string(&ob)
            {
                j_str(&mut m, "output_text", &txt);
            }
            if let Some(hh) = s.prompt_head_hash {
                let hex = hex_encode(&hh);
                j_str(&mut m, "prompt_head_hash", &hex);
                if let Ok(msgs) = self.reconstruct_conversation(&hex) {
                    let arr: Vec<JsonValue> = msgs
                        .into_iter()
                        .map(|(role, content)| {
                            let mut obj = BTreeMap::new();
                            j_str(&mut obj, "role", &role);
                            j_str(&mut obj, "content", &content);
                            JsonValue::Object(obj)
                        })
                        .collect();
                    j_set(&mut m, "messages", JsonValue::Array(arr));
                }
            }
            let attrs = self.resolve_attrs(s.attrs_blob);
            if !attrs.is_empty() {
                j_set(&mut m, "attrs", JsonValue::Object(attrs));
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
            let mut span = parse_span_from_json(&val)?;
            // An export holds a hash without messages when the conversation could not be read.
            // Store such a span without the link, or half of the file would be imported.
            if let Some(hash) = &span.prompt_head_hash
                && !self.merkle_nodes.contains_key(&parse_hash32(hash)?)
            {
                span.prompt_head_hash = None;
            }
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

    #[inline(never)]
    fn ensure_wal_db_id(&mut self) -> u64 {
        if self.wal_pair.db_id == 0 {
            static WAL_DB_ID_COUNTER: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(1);
            let mut id = WAL_DB_ID_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Ok(n) = xchacha20::generate_nonce_24_with_context(None, b"", 0) {
                id ^= le_u64(&n, 0);
            }
            self.wal_pair.db_id = id.max(1);
        }
        self.wal_pair.db_id
    }

    #[inline(never)]
    fn set_wal_base(&mut self, digest: [u8; 16], epoch: u64, ckpt_seq: u64) {
        self.wal_pair.base_digest = digest;
        self.wal_pair.base_epoch = epoch;
        self.wal_pair.base_ckpt_seq = ckpt_seq;
        self.wal_pair.base_digest_set = true;
        self.wal_pair.mid_snap_active = false;
        self.wal_pair.self_digest_set = false;
    }

    #[inline(never)]
    fn capture_wal_base(&mut self) -> Result<(u64, u64, [u8; 16])> {
        let mut d = [0u8; 16];
        let _ = self.to_plaintext_raw(false, Some(&mut d))?;
        let ep = self.wal_pair.plain_epoch;
        let ck = self.checkpoint_wal_seq;
        self.set_wal_base(d, ep, ck);
        Ok((ep, ck, d))
    }

    #[inline(never)]
    fn resolve_wal_base(&mut self) -> Result<(u64, u64, [u8; 16])> {
        if self.wal_pair.base_digest_set && !self.wal_pair.mid_snap_active {
            Ok((
                self.wal_pair.base_epoch,
                self.wal_pair.base_ckpt_seq,
                self.wal_pair.base_digest,
            ))
        } else if self.wal_pair.self_digest_set {
            let ep = self.wal_pair.plain_epoch;
            let ck = self.checkpoint_wal_seq;
            let d = self.wal_pair.self_digest;
            self.set_wal_base(d, ep, ck);
            Ok((ep, ck, d))
        } else {
            self.capture_wal_base()
        }
    }

    /// Assign a persistent database identity and opt into edge format level 2 so plaintext
    /// snapshots and sibling `.tedge.wal` streams (`TEDW\x02` + `TDWP`) pair strictly and reject
    /// foreign or mismatched-generation WALs.
    pub fn bind_wal_identity(&mut self) {
        if self.encryption_key.is_some() {
            return;
        }
        self.edge_format_level = self.edge_format_level.max(EDGE_FORMAT_LEVEL_WAL_PAIRING);
        let db_id = self.ensure_wal_db_id();
        self.wal_pair.persist_db_id = true;
        if self.wal_pair.base_digest_set
            && self.wal_buf.len() >= 5
            && self.wal_buf[0..4] == EDGE_WAL_MAGIC
            && self.wal_buf[4] == EDGE_WAL_VERSION
        {
            let mut upgraded = Vec::with_capacity(self.wal_buf.len() + EDGE_WAL_PAIR_HEADER_BYTES);
            Self::push_wal_header(
                &mut upgraded,
                Some((
                    db_id,
                    self.wal_pair.base_epoch,
                    self.wal_pair.base_ckpt_seq,
                    &self.wal_pair.base_digest,
                )),
            );
            upgraded.extend_from_slice(&self.wal_buf[5..]);
            self.wal_buf = upgraded;
            self.wal_bytes_since_checkpoint = self.wal_buf.len() as u64;
        } else if !self.wal_pair.base_digest_set && !self.wal_pair.mid_snap_active {
            let _ = self.capture_wal_base();
        }
    }

    #[inline(never)]
    fn push_wal_header(dst: &mut Vec<u8>, pair: Option<(u64, u64, u64, &[u8; 16])>) {
        let mut b = [0u8; 5 + EDGE_WAL_PAIR_HEADER_BYTES];
        b[0..4].copy_from_slice(&EDGE_WAL_MAGIC);
        let len = if let Some((db_id, base_epoch, base_ckpt_seq, base_digest)) = pair {
            b[4] = EDGE_WAL_VERSION_PAIRED;
            b[5..9].copy_from_slice(&EDGE_WAL_PAIR_MAGIC);
            b[9] = EDGE_WAL_PAIR_VERSION;
            b[11..19].copy_from_slice(&db_id.to_le_bytes());
            b[19..27].copy_from_slice(&base_epoch.to_le_bytes());
            b[27..35].copy_from_slice(&base_ckpt_seq.to_le_bytes());
            b[35..51].copy_from_slice(base_digest);
            let crc = crc32c(&b[9..51]);
            b[51..55].copy_from_slice(&crc.to_le_bytes());
            5 + EDGE_WAL_PAIR_HEADER_BYTES
        } else {
            b[4] = EDGE_WAL_VERSION;
            5
        };
        dst.extend_from_slice(&b[..len]);
    }

    #[inline(never)]
    fn ensure_wal_buf_header(
        &mut self,
        encrypted: bool,
        precomputed: Option<(u64, u64, u64, &[u8; 16])>,
    ) -> Result<()> {
        if encrypted || self.edge_format_level < EDGE_FORMAT_LEVEL_WAL_PAIRING {
            Self::push_wal_header(&mut self.wal_buf, None);
            return Ok(());
        }
        if let Some((db_id, base_epoch, base_ckpt_seq, digest)) = precomputed {
            Self::push_wal_header(
                &mut self.wal_buf,
                Some((db_id, base_epoch, base_ckpt_seq, digest)),
            );
            return Ok(());
        }
        let (base_epoch, base_ckpt_seq, digest) = self.resolve_wal_base()?;
        let db_id = self.ensure_wal_db_id();
        Self::push_wal_header(
            &mut self.wal_buf,
            Some((db_id, base_epoch, base_ckpt_seq, &digest)),
        );
        Ok(())
    }

    #[inline(never)]
    fn plain_wal_err(seq_err: bool) -> DbError {
        corrupt(if seq_err {
            "plaintext .tedge.wal sequence gap"
        } else {
            "plaintext .tedge.wal pairing mismatch"
        })
    }

    /// Configure whether native `.tedge.wal` appends call `sync_data()` per frame.
    pub fn set_wal_sync(&mut self, sync: bool) {
        self.wal_sync = sync;
    }

    /// Set the minimum persistent auto-checkpoint interval in WAL bytes. The
    /// effective threshold grows with the snapshot. Zero disables auto-checkpoints.
    pub fn set_wal_checkpoint_threshold(&mut self, threshold_bytes: usize) {
        self.wal_checkpoint_threshold_bytes = threshold_bytes;
    }

    pub(crate) fn checkpoint_warning(&self) -> Option<&str> {
        (self.capacity.retry_at != 0).then_some(self.wal_last_error.as_deref()).flatten()
    }

    /// Return current micro-WAL state and recovery telemetry.
    pub fn wal_stats(&self) -> EdgeWalStats {
        #[cfg(not(target_arch = "wasm32"))]
        let persistent_file = self.native_wal.is_some();
        #[cfg(target_arch = "wasm32")]
        let persistent_file = false;
        let needs_checkpoint = self.checkpoint_due();
        EdgeWalStats {
            checkpoint_attempts: self.capacity.checkpoint_attempts,
            snapshot_bytes_upper_bound: self.snapshot_bound(),
            max_store_bytes: self.capacity.max_store_bytes,
            effective_checkpoint_threshold_bytes: self.effective_threshold(),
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
    /// Only one persistent handle may own a snapshot or WAL, even across processes.
    /// A competing open fails immediately with "already open" until the owner is dropped.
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
        let path = path.as_ref();
        Self::open_native(
            path,
            &Self::wal_path_for(path),
            None,
            wal_sync,
            checkpoint_threshold_bytes,
        )
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn open_native(
        snap_path: &Path,
        wal_path: &Path,
        key: Option<&[u8; 32]>,
        wal_sync: bool,
        checkpoint_threshold_bytes: usize,
    ) -> Result<Self> {
        // Both names must be reserved before snapshot creation or recovery: callers
        // can supply a custom WAL shared by otherwise distinct snapshot paths.
        let snapshot = WriterLock::acquire(snap_path)?;
        let wal = if !wal_path.try_exists()? && wal_path == Self::wal_path_for(snap_path) {
            // A snapshot symlink without its own WAL uses the target's sibling.
            WriterLock::acquire(&Self::wal_path_for(&snapshot.path))?
        } else {
            WriterLock::acquire(wal_path)?
        };
        remove_stale_snapshot_temps(&snapshot.path);

        let existing = snapshot.path.try_exists()? && fs::metadata(&snapshot.path)?.len() > 0;
        let mut db = if existing {
            match key {
                Some(k) => Self::open_encrypted(&snapshot.path, *k)?,
                None => Self::open_file(&snapshot.path)?,
            }
        } else {
            let mut fresh = Self::new();
            if let Some(k) = key {
                fresh.set_encryption_key(*k)?;
            }
            fresh.install_snapshot(&snapshot.path, None)?;
            #[cfg(unix)]
            sync_snapshot_parent(&snapshot.path)?;
            fresh
        };

        let wal_bytes = if wal.path.try_exists()? {
            read_file_bounded(&wal.path, WAL_LIMIT)?
        } else {
            Vec::new()
        };
        if wal_bytes.is_empty() {
            // A rotation can leave a newly renamed snapshot with an empty WAL.
            // Persist that name before allowing writes under its key on a new handle.
            #[cfg(unix)]
            if key.is_some() && existing {
                sync_snapshot_parent(&snapshot.path)?;
            }
        } else {
            let rep = db.apply_wal_bytes(&wal_bytes)?;
            db.wal_buf.clear();
            db.wal_recovered_frames = rep.frames_replayed;
            db.wal_truncated_tail_bytes = rep.truncated_tail_bytes as u64;
            db.wal_frames_since_checkpoint = rep.frames_replayed;
            let stale = rep.frames_replayed == 0 && rep.last_seq <= db.checkpoint_wal_seq;
            if stale {
                #[cfg(unix)]
                sync_snapshot_parent(&snapshot.path)?;
                let f = fs::OpenOptions::new().write(true).open(&wal.path)?;
                f.set_len(0)?;
                f.sync_all()?;
                db.wal_bytes_since_checkpoint = 0;
            } else {
                db.wal_bytes_since_checkpoint = rep.valid_bytes as u64;
                if rep.truncated_tail_bytes > 0 {
                    let f = fs::OpenOptions::new().write(true).open(&wal.path)?;
                    f.set_len(rep.valid_bytes as u64)?;
                    f.sync_all()?;
                }
            }
        }

        let mut file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&wal.path)?;
        db.wal_bytes_since_checkpoint = file.seek(SeekFrom::End(0))?;
        db.wal_enabled = true;
        db.wal_sync = wal_sync;
        db.wal_checkpoint_threshold_bytes = checkpoint_threshold_bytes;
        db.native_wal = Some(NativeWalState {
            file,
            snapshot,
            wal,
            checkpoint_pending: false,
            wal_poisoned: false,
        });
        Ok(db)
    }

    /// Open (or create) an XChaCha20-Poly1305 encrypted persistent database backed by
    /// `snap_path` (`TEDE` v1) and `wal_path` (`TEWE` v1 encrypted WAL frames).
    /// Both paths are exclusive until drop, as for [`Self::open_persistent`].
    /// Zero plaintext turns, memories, blobs, or vectors ever hit disk.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_with_wal_encrypted(
        snap_path: impl AsRef<Path>,
        wal_path: impl AsRef<Path>,
        key: [u8; 32],
    ) -> Result<Self> {
        Self::open_with_wal_encrypted_options(
            snap_path,
            wal_path,
            key,
            false,
            DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES,
        )
    }

    /// Open (or create) an encrypted persistent database at `<path>` + `<path>.wal`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_persistent_encrypted(path: impl AsRef<Path>, key: [u8; 32]) -> Result<Self> {
        let snap = path.as_ref();
        let wal = Self::wal_path_for(snap);
        Self::open_with_wal_encrypted(snap, wal, key)
    }

    /// Open (or create) an encrypted persistent `.tedge` + `.tedge.wal` database with explicit
    /// `fsync` and auto-checkpoint settings. On Unix, opening with an empty or stale WAL
    /// requires syncing the snapshot directory to complete any interrupted rename.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_with_wal_encrypted_options(
        snap_path: impl AsRef<Path>,
        wal_path: impl AsRef<Path>,
        mut key: [u8; 32],
        wal_sync: bool,
        checkpoint_threshold_bytes: usize,
    ) -> Result<Self> {
        let res = Self::open_native(
            snap_path.as_ref(),
            wal_path.as_ref(),
            Some(&key),
            wal_sync,
            checkpoint_threshold_bytes,
        );
        xchacha20::zeroize_bytes(&mut key);
        res
    }

    /// Flush & `sync_data()` the active native `.tedge.wal` file descriptor.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sync_wal(&mut self) -> Result<()> {
        if self.checkpoint_pending() {
            self.finish_checkpoint(true)?;
        }
        if self.recorder_dirty && self.wal_enabled {
            self.commit_recorder(self.flight_recorder.clone(), WAL_OP_FLIGHT_POLICY)?;
        }
        if let Some(nw) = &self.native_wal {
            nw.file.sync_data()?;
        }
        Ok(())
    }

    /// Append a CRC32C-framed micro-WAL record `[TDWF][seq:u64][op_tag:u8][len:u32][crc32c:u32][payload]`.
    /// Once the frame is written it belongs to recovery, so a failed automatic checkpoint
    /// afterwards is reported through `wal_stats().last_error` and never returns Err.
    pub fn append_wal_frame(&mut self, op_tag: u8, payload: &[u8]) -> Result<u64> {
        let seq = self.append_wal_frame_no_checkpoint(op_tag, payload)?;
        self.maybe_auto_checkpoint();
        Ok(seq)
    }

    fn append_wal_frame_no_checkpoint(&mut self, op_tag: u8, payload: &[u8]) -> Result<u64> {
        match self.append_wal_frame_inner(op_tag, payload) {
            Ok(seq) => Ok(seq),
            Err(e) => {
                self.wal_last_error = Some(e.to_string());
                Err(e)
            }
        }
    }

    /// Append all frames of one logical write, or none of them. The WAL limit is checked
    /// for the whole batch before the first byte (a native WAL is checkpointed first when
    /// the batch does not fit behind it), and a failed frame cuts the WAL back to its
    /// length before the batch. Callers change memory only after this returns Ok.
    fn append_wal_batch_no_checkpoint(&mut self, frames: &[(u8, Vec<u8>)]) -> Result<()> {
        if frames.is_empty() || !self.wal_enabled || self.wal_replaying {
            return Ok(());
        }
        match self.append_wal_batch_inner(frames) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.wal_last_error = Some(e.to_string());
                Err(e)
            }
        }
    }

    fn append_wal_batch_inner(&mut self, frames: &[(u8, Vec<u8>)]) -> Result<()> {
        let mut payload_bytes = 0usize;
        for (_, payload) in frames {
            if payload.len() > MAX_EDGE_WAL_FRAME_BYTES {
                return Err(too_large("WAL frame exceeds max"));
            }
            payload_bytes = payload_bytes.saturating_add(payload.len());
        }
        if self.checkpoint_pending() {
            // Memory is still unchanged, so finishing the installed snapshot is safe here
            // and no frame of this batch can trigger it part-way through.
            self.finish_checkpoint(true)?;
        }
        #[cfg(not(target_arch = "wasm32"))]
        if self.native_wal.is_some()
            && self.effective_threshold() > 0
            && self.wal_bytes_since_checkpoint > 0
            && self.admit_wal_batch(payload_bytes, frames.len()).is_err()
        {
            // The batch does not fit behind the frames already logged. Memory is still
            // unchanged, so a snapshot now holds exactly the state before this batch, which
            // then starts an empty WAL. Per-frame appends got the same room by checkpointing
            // between frames; refusing here would refuse the same page on every retry.
            // A zero interval disables automatic checkpoints, so that handle still refuses.
            self.checkpoint()?;
        }
        self.admit_wal_batch(payload_bytes, frames.len())?;
        let start_bytes = self.wal_bytes_since_checkpoint;
        let start_buf = self.wal_buf.len();
        let start_seq = self.wal_seq;
        let start_frame_seq = self.wal_frame_seq;
        let start_frames = self.wal_frames_since_checkpoint;
        for (op_tag, payload) in frames {
            if let Err(e) = self.append_wal_frame_inner(*op_tag, payload) {
                self.rollback_wal_batch(start_bytes, start_buf);
                self.wal_seq = start_seq;
                self.wal_frame_seq = start_frame_seq;
                self.wal_frames_since_checkpoint = start_frames;
                return Err(e);
            }
        }
        Ok(())
    }

    // A failed frame has already cut its own bytes. Remove the frames this batch wrote
    // before it, so replay can never apply part of a write that returned Err. If the file
    // is not where this handle left it, or the cut fails, poison the handle instead.
    fn rollback_wal_batch(&mut self, start_bytes: u64, start_buf: usize) {
        let cursor = self.wal_bytes_since_checkpoint;
        if cursor == start_bytes {
            return;
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref mut nw) = self.native_wal {
            let wal_sync = self.wal_sync;
            let cut = nw.file.metadata().is_ok_and(|m| m.len() == cursor)
                && nw.file.set_len(start_bytes).is_ok()
                && nw.file.seek(SeekFrom::Start(start_bytes)).is_ok()
                && (!wal_sync || nw.file.sync_data().is_ok());
            if !cut {
                nw.wal_poisoned = true;
            }
            self.wal_bytes_since_checkpoint = start_bytes;
            return;
        }
        self.wal_buf.truncate(start_buf);
        self.wal_bytes_since_checkpoint = start_bytes;
    }

    fn maybe_auto_checkpoint(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        if self.native_wal.is_some()
            && self.checkpoint_due()
            && let Err(e) = self.checkpoint()
        {
            self.capacity.retry_at = self.wal_bytes_since_checkpoint.saturating_add(
                self.effective_threshold().max(DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES) as u64,
            );
            self.wal_last_error = Some(e.to_string());
        }
    }

    fn append_wal_frame_inner(&mut self, op_tag: u8, payload: &[u8]) -> Result<u64> {
        if !self.wal_enabled || self.wal_replaying {
            return Ok(self.wal_seq);
        }
        if payload.len() > MAX_EDGE_WAL_FRAME_BYTES {
            return Err(too_large("WAL frame exceeds max"));
        }
        if self.checkpoint_pending() {
            // Finish only the installed snapshot: the caller may already have applied
            // this mutation in memory, so a fresh snapshot would include it twice on replay.
            self.finish_checkpoint(true)?;
        }
        self.admit_wal(payload.len())?;
        let seq = self
            .wal_seq
            .checked_add(1)
            .ok_or_else(|| corrupt("WAL sequence overflow"))?;

        let payload_len = payload.len() as u32;
        let mut hdr = [0u8; EDGE_WAL_FRAME_HEADER_BYTES];
        hdr[0..4].copy_from_slice(&EDGE_WAL_FRAME_MAGIC);
        hdr[4..12].copy_from_slice(&seq.to_le_bytes());
        hdr[12] = op_tag;
        hdr[13..17].copy_from_slice(&payload_len.to_le_bytes());
        let crc = tdwf_crc(&hdr[4..17], payload);
        hdr[17..21].copy_from_slice(&crc.to_le_bytes());

        // When encryption is active, wrap the inner TDWF frame in an authenticated TEWE v1 frame:
        // [b"TEWE"(4)][version:u16=1][flags:u16=0x0001][seq:u64 LE][nonce:24B][ct_len:u32 LE][ct+tag]
        // with AEAD AAD = [tewe_hdr (44B) || wal_encryption_epoch (8B LE)].
        let encrypted_frame: Option<Vec<u8>> = if let Some(ref enc_key) = self.encryption_key {
            let mut inner_frame = Vec::with_capacity(EDGE_WAL_FRAME_HEADER_BYTES + payload.len());
            inner_frame.extend_from_slice(&hdr);
            inner_frame.extend_from_slice(payload);

            let ct_len = inner_frame
                .len()
                .checked_add(xchacha20::TAG_LEN)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| too_large("encrypted WAL frame length overflow"))?;

            let mut tewe_hdr = [0u8; EDGE_WAL_ENC_FRAME_HEADER_BYTES];
            tewe_hdr[0..4].copy_from_slice(&EDGE_WAL_ENC_FRAME_MAGIC);
            tewe_hdr[4..6].copy_from_slice(&EDGE_WAL_ENC_VERSION.to_le_bytes());
            tewe_hdr[6..8].copy_from_slice(&EDGE_WAL_ENC_FLAG_EPOCH_BOUND.to_le_bytes());
            tewe_hdr[8..16].copy_from_slice(&seq.to_le_bytes());
            let nonce = match xchacha20::generate_nonce_24_with_context(
                Some(enc_key.0.as_ref()),
                &tewe_hdr[0..16],
                self.wal_encryption_epoch,
            ) {
                Ok(n) => n,
                Err(e) => {
                    xchacha20::zeroize_bytes(&mut inner_frame);
                    return Err(e);
                }
            };
            tewe_hdr[16..40].copy_from_slice(&nonce);
            tewe_hdr[40..44].copy_from_slice(&ct_len.to_le_bytes());

            let tewe_aad = tewe_epoch_aad(&tewe_hdr, self.wal_encryption_epoch);
            let ct_and_tag = xchacha20::xchacha20_poly1305_encrypt(
                enc_key.0.as_ref(),
                &nonce,
                &tewe_aad,
                &inner_frame,
            );
            xchacha20::zeroize_bytes(&mut inner_frame);

            let mut framed = Vec::with_capacity(EDGE_WAL_ENC_FRAME_HEADER_BYTES + ct_and_tag.len());
            framed.extend_from_slice(&tewe_hdr);
            framed.extend_from_slice(&ct_and_tag);
            Some(framed)
        } else {
            None
        };

        #[cfg(not(target_arch = "wasm32"))]
        if self.native_wal.is_some() {
            let need_header = self.wal_bytes_since_checkpoint == 0;
            let plain_pair = if need_header
                && encrypted_frame.is_none()
                && self.edge_format_level >= EDGE_FORMAT_LEVEL_WAL_PAIRING
            {
                let (base_epoch, base_ckpt_seq, base_digest) =
                    if self.wal_pair.base_digest_set && !self.wal_pair.mid_snap_active {
                        (
                            self.wal_pair.base_epoch,
                            self.wal_pair.base_ckpt_seq,
                            self.wal_pair.base_digest,
                        )
                    } else if self.wal_pair.self_digest_set {
                        (
                            self.wal_pair.plain_epoch,
                            self.checkpoint_wal_seq,
                            self.wal_pair.self_digest,
                        )
                    } else {
                        let mut d = [0u8; 16];
                        let _ = self.to_plaintext_raw(false, Some(&mut d))?;
                        (self.wal_pair.plain_epoch, self.checkpoint_wal_seq, d)
                    };
                let db_id = self.ensure_wal_db_id();
                Some((db_id, base_epoch, base_ckpt_seq, base_digest))
            } else {
                None
            };
            if let Some(ref mut nw) = self.native_wal {
                let frame_len = encrypted_frame
                    .as_ref()
                    .map_or(EDGE_WAL_FRAME_HEADER_BYTES + payload.len(), Vec::len);
                let hdr_len = if need_header {
                    5 + if plain_pair.is_some() {
                        EDGE_WAL_PAIR_HEADER_BYTES
                    } else {
                        0
                    }
                } else {
                    0
                };
                let mut buf = Vec::with_capacity(hdr_len + frame_len);
                if need_header {
                    Self::push_wal_header(
                        &mut buf,
                        plain_pair
                            .as_ref()
                            .map(|(id, ep, ck, d)| (*id, *ep, *ck, d)),
                    );
                }
                if let Some(ref ef) = encrypted_frame {
                    buf.extend_from_slice(ef);
                } else {
                    buf.extend_from_slice(&hdr);
                    buf.extend_from_slice(payload);
                }

                if nw.wal_poisoned {
                    return Err(DbError::Storage(
                        "WAL handle poisoned after failed rollback; checkpoint or reopen".into(),
                    ));
                }
                let prev_offset = self.wal_bytes_since_checkpoint;
                let actual_len = nw.file.metadata()?.len();
                if actual_len != prev_offset {
                    return Err(DbError::InvalidArgument(format!(
                        "WAL length mismatch before append (expected {prev_offset} bytes, found {actual_len}); refusing to overwrite acknowledged frames"
                    )));
                }
                nw.file.seek(SeekFrom::Start(prev_offset))?;
                let write_res = wal_write_and_sync(&mut nw.file, &buf, self.wal_sync);
                if let Err(e) = write_res {
                    // Cut the WAL back to the last good offset so subsequent acknowledged frames
                    // never follow torn bytes; poison the handle if rollback itself fails.
                    if nw.file.set_len(prev_offset).is_err()
                        || nw.file.seek(SeekFrom::Start(prev_offset)).is_err()
                    {
                        nw.wal_poisoned = true;
                    }
                    return Err(e.into());
                }
                if let Some((_, base_epoch, base_ckpt_seq, base_digest)) = plain_pair {
                    self.set_wal_base(base_digest, base_epoch, base_ckpt_seq);
                }
                self.wal_seq = seq;
                self.wal_frame_seq = self.wal_frame_seq.saturating_add(1);
                self.wal_bytes_since_checkpoint = self
                    .wal_bytes_since_checkpoint
                    .saturating_add(buf.len() as u64);
                self.wal_frames_since_checkpoint = self.wal_frames_since_checkpoint.saturating_add(1);
                return Ok(seq);
            }
        }

        if self.wal_buf.is_empty() {
            self.ensure_wal_buf_header(encrypted_frame.is_some(), None)?;
        }
        if let Some(ref ef) = encrypted_frame {
            self.wal_buf.extend_from_slice(ef);
        } else {
            self.wal_buf.extend_from_slice(&hdr);
            self.wal_buf.extend_from_slice(payload);
        }
        self.wal_seq = seq;
        self.wal_frame_seq = self.wal_frame_seq.saturating_add(1);
        self.wal_bytes_since_checkpoint = self.wal_buf.len() as u64;
        self.wal_frames_since_checkpoint = self.wal_frames_since_checkpoint.saturating_add(1);
        Ok(seq)
    }

    /// Export uncommitted micro-WAL bytes (`TEDW\x01` + `TDWF`/`TEWE` frames) for browser
    /// OPFS/IndexedDB incremental persistence or remote replication.
    ///
    /// An empty result means that there are no frames. If the WAL file of a persistent handle
    /// cannot be read, the read error is returned instead.
    pub fn export_wal_bytes(&self) -> Result<Vec<u8>> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref nw) = self.native_wal {
            return read_file_bounded(&nw.wal.path, WAL_LIMIT);
        }
        Ok(self.wal_buf.clone())
    }

    /// Replay a micro-WAL byte stream (`TEDW\x01` with `TDWF` or encrypted `TEWE` v1 frames).
    ///
    /// - Plaintext `TDWF`: verifies magic, 32 MiB cap, bounds, and CRC32C; stops cleanly at a
    ///   truncated or corrupt trailing frame (power-loss torn-tail recovery).
    /// - Encrypted `TEWE` v1: **FAILS CLOSED** if encryption key is missing, wrong, or ANY byte
    ///   (header, seq, nonce, ciphertext, or Poly1305 tag) is tampered; preserves torn-tail
    ///   recovery ONLY when the frame is genuinely truncated at EOF (`rem < 44` or `frame_end > bytes.len()`).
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
            if bytes.len() >= 4
                && bytes[0..4] == EDGE_WAL_ENC_FRAME_MAGIC
                && self.encryption_key.is_none()
            {
                return Err(perm_denied("encrypted .tedge.wal frame requires encryption key"));
            }
            // Torn file header from mid-write power loss -> recover cleanly at offset 0.
            return Ok(EdgeWalReplayReport {
                frames_replayed: 0,
                valid_bytes: 0,
                truncated_tail_bytes: bytes.len(),
                last_seq: self.wal_seq,
            });
        }
        let (mut pos, wal_version) = if bytes[0..4] == EDGE_WAL_MAGIC {
            if bytes[4] != EDGE_WAL_VERSION && bytes[4] != EDGE_WAL_VERSION_PAIRED {
                return Err(corrupt("unsupported .tedge.wal version"));
            }
            (5usize, bytes[4])
        } else if bytes[0..4] == EDGE_WAL_ENC_FRAME_MAGIC {
            (0usize, 0u8)
        } else {
            return Err(corrupt("invalid .tedge.wal magic bytes"));
        };
        if wal_version == EDGE_WAL_VERSION_PAIRED {
            if bytes.len() < 9 && EDGE_WAL_PAIR_MAGIC.starts_with(&bytes[5..]) {
                return Ok(EdgeWalReplayReport {
                    frames_replayed: 0,
                    valid_bytes: 5,
                    truncated_tail_bytes: bytes.len() - 5,
                    last_seq: self.wal_seq,
                });
            }
            if bytes.get(5..9) != Some(EDGE_WAL_PAIR_MAGIC.as_slice()) {
                return Err(Self::plain_wal_err(false));
            }
        } else if wal_version == EDGE_WAL_VERSION
            && bytes.get(5..9) == Some(EDGE_WAL_PAIR_MAGIC.as_slice())
        {
            return Err(Self::plain_wal_err(false));
        }

        #[cfg(not(target_arch = "wasm32"))]
        let retain_in_mem = self.native_wal.is_none();
        #[cfg(target_arch = "wasm32")]
        let retain_in_mem = true;

        let mut seen_span_ids = Hash32Set::with_capacity(self.spans.len());
        for s in &self.spans {
            seen_span_ids.insert(blake3::hash(s.span_id.as_bytes()));
        }
        let prev_replaying = self.wal_replaying;
        self.wal_replaying = true;

        let loop_res = self.apply_wal_frames_loop(bytes, &mut pos, retain_in_mem, &mut seen_span_ids);
        self.wal_replaying = prev_replaying;

        let (frames_replayed, last_seq, truncated_tail_bytes) = loop_res?;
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

    fn apply_wal_frames_loop(
        &mut self,
        bytes: &[u8],
        pos: &mut usize,
        retain_in_mem: bool,
        seen_span_ids: &mut Hash32Set,
    ) -> Result<(u64, u64, usize)> {
        // ── Phase 1: Strictly read-only decrypt, Poly1305 authenticate, contiguous-sequence verify,
        // and parse ALL frames into `staged` before mutating ANY state in `self`! ──
        let mut cur_pos = *pos;
        let mut last_seq = self.wal_seq;
        let mut truncated_tail_bytes = 0usize;
        let mut expected_enc_seq = self
            .checkpoint_wal_seq
            .max(self.wal_seq)
            .checked_add(1)
            .ok_or_else(|| corrupt("WAL sequence overflow"))?;
        let mut last_stale_enc_seq = 0u64;
        let mut seen_live_enc_frame = false;
        let mut plain_stale_window = false;
        let mut plain_adopt_db_id = 0u64;
        let mut plain_matched_exact_base = false;
        let mut is_paired_plain_wal = false;
        let mut plain_pair_hdr: Option<(u64, u64, u64, [u8; 16])> = None;
        let mut expected_plain_seq = expected_enc_seq;
        let mut last_stale_plain_seq = 0u64;
        let mut seen_live_plain_frame = false;
        let mut staged: Vec<StagedWalEntry> = Vec::new();

        if bytes.get(cur_pos..cur_pos + 4) == Some(EDGE_WAL_PAIR_MAGIC.as_slice()) {
            if self.encryption_key.is_some() {
                return Err(perm_denied("plaintext TDWF WAL frame rejected on encrypted EdgeDb"));
            }
            is_paired_plain_wal = true;
            let Some(h) = bytes.get(cur_pos..cur_pos + EDGE_WAL_PAIR_HEADER_BYTES) else {
                if bytes_contains_subslice(&bytes[cur_pos + 4..], &EDGE_WAL_FRAME_MAGIC) {
                    return Err(Self::plain_wal_err(false));
                }
                *pos = cur_pos;
                return Ok((0, last_seq, bytes.len() - cur_pos));
            };
            let wal_db_id = le_u64(h, 6);
            if h[4] != EDGE_WAL_PAIR_VERSION
                || h[5] != 0
                || wal_db_id == 0
                || crc32c(&h[4..46]) != le_u32(h, 46)
            {
                return Err(Self::plain_wal_err(false));
            }
            let wal_base_epoch = le_u64(h, 14);
            let wal_base_ckpt_seq = le_u64(h, 22);
            let mut wal_base_digest_arr = [0u8; 16];
            wal_base_digest_arr.copy_from_slice(&h[30..46]);

            let mut plain_self_digest = [0u8; 16];
            if self.wal_pair.self_digest_set {
                plain_self_digest = self.wal_pair.self_digest;
            } else if self.wal_pair.base_digest_set && !self.wal_pair.mid_snap_active {
                plain_self_digest = self.wal_pair.base_digest;
            } else {
                let _ = self.to_plaintext_raw(false, Some(&mut plain_self_digest))?;
            }

            let id_ok = self.wal_pair.db_id == 0 || wal_db_id == self.wal_pair.db_id;
            let matches_mid_wal = self.wal_pair.mid_snap_active
                && self.wal_pair.base_digest_set
                && wal_base_epoch == self.wal_pair.base_epoch
                && wal_base_ckpt_seq == self.wal_pair.base_ckpt_seq
                && wal_base_digest_arr == self.wal_pair.base_digest
                && id_ok;
            let matches_exact_base = wal_base_epoch == self.wal_pair.plain_epoch
                && wal_base_ckpt_seq == self.checkpoint_wal_seq
                && wal_base_digest_arr == plain_self_digest
                && id_ok;

            if matches_mid_wal || matches_exact_base {
                if self.wal_pair.db_id == 0 {
                    plain_adopt_db_id = wal_db_id;
                }
                plain_matched_exact_base = !matches_mid_wal && matches_exact_base;
                plain_pair_hdr = Some((
                    wal_db_id,
                    wal_base_epoch,
                    wal_base_ckpt_seq,
                    wal_base_digest_arr,
                ));
            } else if self.wal_pair.db_id != 0
                && wal_db_id == self.wal_pair.db_id
                && wal_base_epoch <= self.wal_pair.plain_epoch
                && wal_base_ckpt_seq <= self.checkpoint_wal_seq
            {
                plain_stale_window = true;
            } else {
                return Err(Self::plain_wal_err(false));
            }
            cur_pos += EDGE_WAL_PAIR_HEADER_BYTES;
        } else if self.encryption_key.is_none()
            && self.wal_pair.persist_db_id
            && self.wal_pair.db_id != 0
        {
            // Legacy unpaired TEDW\x01 WAL beside an identity-bound snapshot: skip frames already
            // reflected in the snapshot (upgrade path), but reject any live frame fail-closed.
            plain_stale_window = true;
        }

        while cur_pos < bytes.len() {
            let rem = bytes.len() - cur_pos;

            if rem >= 4 && bytes[cur_pos..cur_pos + 4] == EDGE_WAL_ENC_FRAME_MAGIC {
                let Some(enc_key) = self.encryption_key.as_ref() else {
                    return Err(perm_denied("encrypted .tedge.wal frame requires encryption key"));
                };
                if rem < EDGE_WAL_ENC_FRAME_HEADER_BYTES {
                    if bytes_contains_subslice(&bytes[cur_pos + 4..], &EDGE_WAL_ENC_FRAME_MAGIC) {
                        return Err(corrupt("encrypted .tedge.wal TEWE header truncated mid-stream"));
                    }
                    truncated_tail_bytes = rem;
                    break;
                }
                if le_u16(bytes, cur_pos + 4) != EDGE_WAL_ENC_VERSION {
                    return Err(corrupt("unsupported encrypted .tedge.wal TEWE version"));
                }
                let flags = le_u16(bytes, cur_pos + 6);
                if flags != EDGE_WAL_ENC_FLAG_EPOCH_BOUND
                    && !(flags == 0 && self.wal_encryption_epoch <= 1)
                {
                    return Err(corrupt("unsupported or expired encrypted .tedge.wal TEWE flags"));
                }
                let outer_seq = le_u64(bytes, cur_pos + 8);
                let mut nonce = [0u8; 24];
                nonce.copy_from_slice(&bytes[cur_pos + 16..cur_pos + 40]);
                let ct_len = le_u32(bytes, cur_pos + 40) as usize;

                let min_ct_len = EDGE_WAL_FRAME_HEADER_BYTES + xchacha20::TAG_LEN;
                let max_ct_len =
                    MAX_EDGE_WAL_FRAME_BYTES + EDGE_WAL_FRAME_HEADER_BYTES + xchacha20::TAG_LEN;
                if ct_len < min_ct_len || ct_len > max_ct_len {
                    return Err(corrupt("invalid encrypted .tedge.wal TEWE ciphertext length"));
                }
                let Some(ct_start) = cur_pos.checked_add(EDGE_WAL_ENC_FRAME_HEADER_BYTES) else {
                    return Err(corrupt("TEWE frame header offset overflow"));
                };
                let Some(frame_end) = ct_start.checked_add(ct_len) else {
                    return Err(corrupt("TEWE frame end offset overflow"));
                };
                if frame_end > bytes.len() {
                    // Fail closed if another `TEWE` frame follows in the buffer (mid-stream `ct_len`
                    // tamper); allow crash torn-tail recovery ONLY for genuine EOF truncation!
                    if bytes_contains_subslice(&bytes[cur_pos + 4..], &EDGE_WAL_ENC_FRAME_MAGIC) {
                        return Err(corrupt("encrypted .tedge.wal TEWE ct_len tampered mid-stream"));
                    }
                    truncated_tail_bytes = rem;
                    break;
                }

                let mut tewe_hdr = [0u8; EDGE_WAL_ENC_FRAME_HEADER_BYTES];
                tewe_hdr.copy_from_slice(&bytes[cur_pos..ct_start]);
                let ct_and_tag = &bytes[ct_start..frame_end];
                let mut inner = if flags == EDGE_WAL_ENC_FLAG_EPOCH_BOUND {
                    let cur_aad = tewe_epoch_aad(&tewe_hdr, self.wal_encryption_epoch);
                    match xchacha20::xchacha20_poly1305_decrypt(
                        enc_key.0.as_ref(),
                        &nonce,
                        &cur_aad,
                        ct_and_tag,
                    ) {
                        Ok(pt) => pt,
                        Err(e) => {
                            if outer_seq <= self.checkpoint_wal_seq && self.wal_encryption_epoch > 1
                            {
                                let prev_aad =
                                    tewe_epoch_aad(&tewe_hdr, self.wal_encryption_epoch - 1);
                                xchacha20::xchacha20_poly1305_decrypt(
                                    enc_key.0.as_ref(),
                                    &nonce,
                                    &prev_aad,
                                    ct_and_tag,
                                )?
                            } else {
                                return Err(e);
                            }
                        }
                    }
                } else {
                    xchacha20::xchacha20_poly1305_decrypt(
                        enc_key.0.as_ref(),
                        &nonce,
                        &tewe_hdr,
                        ct_and_tag,
                    )?
                };

                if inner.len() < EDGE_WAL_FRAME_HEADER_BYTES
                    || inner[0..4] != EDGE_WAL_FRAME_MAGIC
                {
                    xchacha20::zeroize_bytes(&mut inner);
                    return Err(corrupt("decrypted TEWE frame does not contain valid TDWF inner header"));
                }
                let (inner_seq, op_tag, inner_payload_len, inner_expected_crc) =
                    decode_tdwf_header(&inner);
                if inner_seq != outer_seq
                    || EDGE_WAL_FRAME_HEADER_BYTES.checked_add(inner_payload_len)
                        != Some(inner.len())
                {
                    xchacha20::zeroize_bytes(&mut inner);
                    return Err(corrupt("decrypted TEWE frame inner seq/length mismatch"));
                }
                let inner_payload = &inner[EDGE_WAL_FRAME_HEADER_BYTES..];
                if tdwf_crc(&inner[4..17], inner_payload) != inner_expected_crc {
                    xchacha20::zeroize_bytes(&mut inner);
                    return Err(corrupt("decrypted TEWE frame inner CRC32C mismatch"));
                }

                if outer_seq <= self.checkpoint_wal_seq {
                    xchacha20::zeroize_bytes(&mut inner);
                    if seen_live_enc_frame || outer_seq <= last_stale_enc_seq {
                        return Err(corrupt(
                            "encrypted .tedge.wal out-of-order or duplicate stale sequence",
                        ));
                    }
                    last_stale_enc_seq = outer_seq;
                    last_seq = last_seq.max(outer_seq);
                    cur_pos = frame_end;
                    continue;
                }

                if outer_seq != expected_enc_seq {
                    xchacha20::zeroize_bytes(&mut inner);
                    return Err(corrupt(
                        "encrypted .tedge.wal sequence gap, reorder, or duplicate",
                    ));
                }
                seen_live_enc_frame = true;
                expected_enc_seq = expected_enc_seq
                    .checked_add(1)
                    .ok_or_else(|| corrupt("WAL sequence overflow"))?;

                let parsed_op = Self::parse_wal_op(op_tag, inner_payload);
                xchacha20::zeroize_bytes(&mut inner);
                let op = parsed_op?;

                staged.push(StagedWalEntry {
                    seq: outer_seq,
                    op,
                    raw_start: cur_pos,
                    raw_end: frame_end,
                    is_encrypted: true,
                });
                last_seq = last_seq.max(outer_seq);
                cur_pos = frame_end;
                continue;
            }

            if rem >= 4 && bytes[cur_pos..cur_pos + 4] == EDGE_WAL_FRAME_MAGIC {
                if self.encryption_key.is_some() {
                    return Err(perm_denied("plaintext TDWF WAL frame rejected on encrypted EdgeDb"));
                }
                if rem < EDGE_WAL_FRAME_HEADER_BYTES {
                    truncated_tail_bytes = rem;
                    break;
                }
                let (seq, op_tag, payload_len, expected_crc) =
                    decode_tdwf_header(&bytes[cur_pos..]);

                if payload_len > MAX_EDGE_WAL_FRAME_BYTES {
                    truncated_tail_bytes = rem;
                    break;
                }
                let Some(payload_start) = cur_pos.checked_add(EDGE_WAL_FRAME_HEADER_BYTES) else {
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
                if tdwf_crc(&bytes[cur_pos + 4..cur_pos + 17], payload) != expected_crc {
                    truncated_tail_bytes = rem;
                    break;
                }

                if seq <= self.checkpoint_wal_seq
                    || (seq <= self.wal_seq && !plain_stale_window && !seen_live_plain_frame)
                {
                    if seen_live_plain_frame
                        || (is_paired_plain_wal && seq <= last_stale_plain_seq)
                    {
                        return Err(Self::plain_wal_err(true));
                    }
                    last_stale_plain_seq = last_stale_plain_seq.max(seq);
                    last_seq = last_seq.max(seq);
                    cur_pos = frame_end;
                    continue;
                }
                if plain_stale_window {
                    return Err(Self::plain_wal_err(false));
                }
                if seq != expected_plain_seq {
                    return Err(Self::plain_wal_err(true));
                }
                seen_live_plain_frame = true;
                expected_plain_seq = expected_plain_seq
                    .checked_add(1)
                    .ok_or_else(|| corrupt("WAL sequence overflow"))?;

                let op = Self::parse_wal_op(op_tag, payload)?;
                staged.push(StagedWalEntry {
                    seq,
                    op,
                    raw_start: cur_pos,
                    raw_end: frame_end,
                    is_encrypted: false,
                });
                last_seq = last_seq.max(seq);
                cur_pos = frame_end;
                continue;
            }

            // Unrecognized magic bytes:
            // On encrypted DBs, fail closed when >= 4 bytes remain (prevents magic-bit-flip
            // tampering from silently dropping frames); allow < 4 byte EOF torn tail.
            if self.encryption_key.is_some() && rem >= 4 {
                return Err(corrupt("corrupted or tampered encrypted .tedge.wal frame magic"));
            }
            truncated_tail_bytes = rem;
            break;
        }

        // ── Phase 2: All frames passed Poly1305/CRC32C, sequence, and op validation; commit atomically! ──
        if plain_adopt_db_id != 0 {
            self.wal_pair.db_id = plain_adopt_db_id;
            self.wal_pair.persist_db_id = true;
            self.edge_format_level = self.edge_format_level.max(EDGE_FORMAT_LEVEL_WAL_PAIRING);
        }
        if let Some((_, ep, ck, d)) = plain_pair_hdr
            && (!self.wal_pair.base_digest_set || plain_matched_exact_base)
        {
            self.set_wal_base(d, ep, ck);
        } else if retain_in_mem
            && !staged.is_empty()
            && !staged[0].is_encrypted
            && plain_pair_hdr.is_none()
            && !self.wal_pair.base_digest_set
            && !self.wal_pair.mid_snap_active
        {
            let _ = self.capture_wal_base()?;
        }
        if retain_in_mem && self.wal_buf.is_empty() && !staged.is_empty() {
            self.ensure_wal_buf_header(
                staged[0].is_encrypted,
                plain_pair_hdr.as_ref().map(|(id, ep, ck, d)| (*id, *ep, *ck, d)),
            )?;
        }

        let mut frames_replayed = 0u64;
        for entry in staged {
            self.apply_staged_wal_op(entry.op, seen_span_ids)?;
            if retain_in_mem {
                self.wal_buf
                    .extend_from_slice(&bytes[entry.raw_start..entry.raw_end]);
                self.wal_bytes_since_checkpoint = self.wal_buf.len() as u64;
                self.wal_frames_since_checkpoint =
                    self.wal_frames_since_checkpoint.saturating_add(1);
            }
            frames_replayed += 1;
            self.wal_seq = self.wal_seq.max(entry.seq);
            if entry.is_encrypted {
                self.wal_frame_seq = self.wal_frame_seq.saturating_add(1);
            }
        }
        *pos = cur_pos;

        Ok((frames_replayed, last_seq, truncated_tail_bytes))
    }

    #[inline(never)]
    fn parse_wal_op(op_tag: u8, payload: &[u8]) -> Result<StagedWalOp> {
        let mut pos = 0usize;
        match op_tag {
            WAL_OP_INGEST_SPAN => {
                let span_id = read_str(payload, &mut pos)?;
                let trace_id = read_str(payload, &mut pos)?;
                let ts = v_dec(payload, &mut pos)?;
                let meta = decode_span_meta_wal(payload, &mut pos)?;
                let has_messages = read_u8(payload, &mut pos)? != 0;
                if has_messages {
                    let prefix_head = read_opt_hash(payload, &mut pos)?;
                    let tail = Self::read_wal_msg_tail(payload, &mut pos)?;
                    Ok(StagedWalOp::IngestSpan {
                        span_id,
                        trace_id,
                        ts,
                        meta: Box::new(meta),
                        messages: Some(StagedWalMessages { prefix_head, tail }),
                        prompt_head: None,
                    })
                } else {
                    let ph = read_opt_hash(payload, &mut pos)?;
                    Ok(StagedWalOp::IngestSpan {
                        span_id,
                        trace_id,
                        ts,
                        meta: Box::new(meta),
                        messages: None,
                        prompt_head: ph,
                    })
                }
            }
            WAL_OP_INGEST_MESSAGES => {
                let span_id = read_str(payload, &mut pos)?;
                let trace_id = read_str(payload, &mut pos)?;
                let ts = v_dec(payload, &mut pos)?;
                let prefix_head = read_opt_hash(payload, &mut pos)?;
                let tail = Self::read_wal_msg_tail(payload, &mut pos)?;
                let mut meta = decode_span_meta_wal(payload, &mut pos)?;
                if meta.name.is_none() {
                    meta.name = Some("llm.chat".into());
                }
                Ok(StagedWalOp::IngestSpan {
                    span_id,
                    trace_id,
                    ts,
                    meta: Box::new(meta),
                    messages: Some(StagedWalMessages { prefix_head, tail }),
                    prompt_head: None,
                })
            }
            WAL_OP_PUT_BLOB => {
                let mode = read_u8(payload, &mut pos)?;
                if mode == 0 {
                    Ok(StagedWalOp::PutBlobRef(read_hash(payload, &mut pos)?))
                } else if mode == 1 {
                    let raw_len = usize::try_from(v_dec(payload, &mut pos)?)
                        .map_err(|_| corrupt("WAL blob len overflow"))?;
                    if raw_len > MAX_EDGE_WAL_FRAME_BYTES {
                        return Err(too_large("WAL blob exceeds frame cap"));
                    }
                    let comp = read_bytes(payload, &mut pos)?;
                    let raw = lz4::decompress_bounded(&comp, raw_len)?;
                    Ok(StagedWalOp::PutBlobRaw(raw))
                } else {
                    Err(corrupt("unknown WAL put_blob mode"))
                }
            }
            WAL_OP_PUT_FRAME => {
                let mode = read_u8(payload, &mut pos)?;
                match mode {
                    0 => {
                        let hash = read_hash(payload, &mut pos)?;
                        let fmt = read_str(payload, &mut pos)?;
                        Ok(StagedWalOp::PutFrameRef { hash, fmt })
                    }
                    1 | 2 => {
                        let base_hash = if mode == 2 {
                            Some(read_hash(payload, &mut pos)?)
                        } else {
                            None
                        };
                        let (width, height, fmt, data) =
                            Self::read_wal_lz4_frame(payload, &mut pos)?;
                        Ok(StagedWalOp::PutFrameData {
                            base_hash,
                            data,
                            width,
                            height,
                            fmt,
                        })
                    }
                    _ => Err(corrupt("unknown WAL put_frame mode")),
                }
            }
            WAL_OP_UPSERT_VECTOR => {
                let id = read_str(payload, &mut pos)?;
                let namespace = read_str(payload, &mut pos)?;
                let vec = read_f32_slice(payload, &mut pos)?;
                if id.is_empty() {
                    return Err(inv_arg("vector id must not be empty"));
                }
                validate_vector(&vec)?;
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
                Ok(StagedWalOp::UpsertVector {
                    id,
                    namespace,
                    vec,
                    text,
                    meta,
                })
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
                let valid_from_ms = v_dec(payload, &mut pos)?;
                let ingested_at_ms = v_dec(payload, &mut pos)?;
                let importance = read_f32(payload, &mut pos)?;
                if id.is_empty() {
                    return Err(inv_arg("memory id must not be empty"));
                }
                if user_id.is_empty() {
                    return Err(inv_arg("user_id must not be empty"));
                }
                if !importance.is_finite() {
                    return Err(inv_arg("importance must be finite"));
                }
                if let Some(ref emb) = embedding {
                    validate_vector(emb)?;
                }
                Ok(StagedWalOp::Remember {
                    id,
                    user_id,
                    content,
                    embedding,
                    valid_from_ms,
                    ingested_at_ms,
                    importance,
                })
            }
            WAL_OP_INVALIDATE_MEMORY => {
                let id = read_str(payload, &mut pos)?;
                let invalid_at_ms = v_dec(payload, &mut pos)?;
                Ok(StagedWalOp::InvalidateMemory { id, invalid_at_ms })
            }
            WAL_OP_ADD_MEMORY_EDGE => {
                let from_id = read_str(payload, &mut pos)?;
                let relation = read_str(payload, &mut pos)?;
                let to_id = read_str(payload, &mut pos)?;
                Ok(StagedWalOp::AddMemoryEdge {
                    from_id,
                    relation,
                    to_id,
                })
            }
            WAL_OP_INGEST_SENSOR_FRAME => {
                let episode_id = read_str(payload, &mut pos)?;
                let ts = v_dec(payload, &mut pos)?;
                let modality = read_str(payload, &mut pos)?;
                let vals = read_f32_slice(payload, &mut pos)?;
                Ok(StagedWalOp::IngestSensorFrame {
                    episode_id,
                    ts,
                    modality,
                    vals,
                })
            }
            WAL_OP_COMPACTION_SUMMARY => {
                let text = std::str::from_utf8(payload)
                    .map_err(|_| corrupt("invalid summary WAL frame"))?;
                Ok(StagedWalOp::CompactionSummary(Box::new(json::parse(text)?)))
            }
            #[cfg(not(target_arch = "wasm32"))]
            WAL_OP_FLIGHT_POLICY | WAL_OP_FLIGHT_ENQUEUE => {
                Ok(StagedWalOp::FlightState(payload.to_vec()))
            }
            #[cfg(not(target_arch = "wasm32"))]
            WAL_OP_FLIGHT_ACK | WAL_OP_FLIGHT_NACK => {
                let id = payload.try_into().map_err(|_| corrupt("invalid WAL clip id"))?;
                Ok(if op_tag == WAL_OP_FLIGHT_ACK {
                    StagedWalOp::FlightAck(id)
                } else {
                    StagedWalOp::FlightNack(id)
                })
            }
            WAL_OP_COMPACTION_TURN..=WAL_OP_COMPACTION_DELTA => {
                Self::parse_wal_compaction_op(op_tag, payload)
            }
            WAL_OP_SYNC_MERKLE_NODE => {
                let hash = read_hash(payload, &mut pos)?;
                let parent = read_opt_hash(payload, &mut pos)?;
                let role = read_str(payload, &mut pos)?;
                let content = read_str(payload, &mut pos)?;
                let mut field = || -> Result<u32> {
                    u32::try_from(v_dec(payload, &mut pos)?)
                        .map_err(|_| corrupt("WAL Merkle node field exceeds u32"))
                };
                let depth = field()?;
                let raw_len = field()?;
                let token_est = field()?;
                // Checked here, before replay changes anything, like the sync apply did.
                if compute_merkle_node_hash(parent, &role, content.as_bytes()) != hash {
                    return Err(corrupt("WAL Merkle node hash mismatch"));
                }
                Ok(StagedWalOp::SyncMerkleNode {
                    hash,
                    parent,
                    depth,
                    role,
                    content,
                    raw_len,
                    token_est,
                })
            }
            _ => Err(corrupt("unknown WAL op_tag")),
        }
    }

    #[inline(never)]
    fn read_wal_msg_tail(payload: &[u8], pos: &mut usize) -> Result<Vec<(String, String)>> {
        let tail_cnt = read_count(payload, pos)?;
        let mut tail = Vec::with_capacity(tail_cnt.min(MAX_INITIAL_CAPACITY));
        for _ in 0..tail_cnt {
            let r = read_str(payload, pos)?;
            let c = read_str(payload, pos)?;
            tail.push((r, c));
        }
        Ok(tail)
    }

    #[inline(never)]
    fn read_wal_lz4_frame(payload: &[u8], pos: &mut usize) -> Result<(u32, u32, String, Vec<u8>)> {
        let width = v_dec(payload, pos)? as u32;
        let height = v_dec(payload, pos)? as u32;
        let fmt = read_str(payload, pos)?;
        let raw_len = usize::try_from(v_dec(payload, pos)?)
            .map_err(|_| corrupt("WAL frame len overflow"))?;
        if raw_len > MAX_EDGE_WAL_FRAME_BYTES {
            return Err(too_large("WAL frame exceeds cap"));
        }
        let comp = read_bytes(payload, pos)?;
        let raw = lz4::decompress_bounded(&comp, raw_len)?;
        Ok((width, height, fmt, raw))
    }

    #[inline(never)]
    fn parse_wal_compaction_op(op_tag: u8, payload: &[u8]) -> Result<StagedWalOp> {
        let mut pos = 0usize;
        match op_tag {
            WAL_OP_COMPACTION_TURN => Ok(StagedWalOp::CompactionTurn {
                trace_id: read_str(payload, &mut pos)?,
                tenant_id: read_str(payload, &mut pos)?,
                parent_hash: read_opt_hash(payload, &mut pos)?,
                role: read_str(payload, &mut pos)?,
                content: read_str(payload, &mut pos)?,
                tool_name: read_opt_str(payload, &mut pos)?,
            }),
            WAL_OP_COMPACTION_EDGE => Ok(StagedWalOp::CompactionEdge(Box::new(
                EdgeCompactionRecord::decode_from(payload, &mut pos)?,
            ))),
            WAL_OP_COMPACTION_HEAD => Ok(StagedWalOp::CompactionHead {
                trace_id: read_str(payload, &mut pos)?,
                tenant_id: read_str(payload, &mut pos)?,
                head: read_hash(payload, &mut pos)?,
            }),
            WAL_OP_COMPACTION_DELTA => Ok(StagedWalOp::CompactionDelta(Box::new(
                EdgeCompactionLedger::decode_binary(payload)?,
            ))),
            _ => Err(corrupt("unknown WAL op_tag")),
        }
    }

    #[inline(never)]
    fn apply_staged_wal_op(
        &mut self,
        op: StagedWalOp,
        seen_span_ids: &mut Hash32Set,
    ) -> Result<()> {
        match op {
            StagedWalOp::IngestSpan {
                span_id,
                trace_id,
                ts,
                meta,
                messages,
                prompt_head,
            } => {
                let span_hash = (!span_id.is_empty()).then(|| blake3::hash(span_id.as_bytes()));
                if let Some(sh) = span_hash
                    && seen_span_ids.contains(&sh)
                {
                    return Ok(());
                }
                let prompt_head_hash =
                    if let Some(StagedWalMessages { prefix_head, tail }) = messages {
                        let head = self.intern_message_chain_from_prefix(
                            &trace_id,
                            &span_id,
                            prefix_head,
                            &tail,
                        )?;
                        let has_any = prefix_head.is_some() || !tail.is_empty();
                        has_any.then_some(head)
                    } else {
                        prompt_head
                    };
                if let Some(sh) = span_hash {
                    seen_span_ids.insert(sh);
                }
                let _ = self.alloc_seq();
                self.push_span_record(
                    span_id,
                    trace_id,
                    ts,
                    *meta,
                    prompt_head_hash,
                );
                Ok(())
            }
            StagedWalOp::PutBlobRef(h) => {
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
                Ok(())
            }
            StagedWalOp::PutBlobRaw(raw) => {
                self.chunks.put(&raw);
                Ok(())
            }
            StagedWalOp::PutFrameRef { hash, fmt } => {
                self.strings.intern(&fmt);
                if let Some(e) = self.frames.get_mut(&hash) {
                    e.ref_count += 1;
                    self.frame_logical_bytes += e.raw_len as u64;
                }
                Ok(())
            }
            StagedWalOp::PutFrameData {
                base_hash,
                data,
                width,
                height,
                fmt,
            } => {
                if let Some(bh) = base_hash {
                    let mut full = self.reconstruct_frame_bytes(&bh)?;
                    if full.len() != data.len() {
                        return Err(corrupt("WAL frame delta len mismatch"));
                    }
                    for (b, x) in full.iter_mut().zip(data.iter()) {
                        *b ^= *x;
                    }
                    let base_hex = hex_encode(&bh);
                    let _ = self.put_frame(&full, Some(&base_hex), width, height, &fmt)?;
                } else {
                    let _ = self.put_frame(&data, None, width, height, &fmt)?;
                }
                Ok(())
            }
            StagedWalOp::UpsertVector {
                id,
                namespace,
                vec,
                text,
                meta,
            } => self.upsert_vector(&id, &namespace, &vec, text.as_deref(), meta),
            StagedWalOp::Remember {
                id,
                user_id,
                content,
                embedding,
                valid_from_ms,
                ingested_at_ms,
                importance,
            } => self.remember_with_ingested_at(
                &id,
                &user_id,
                &content,
                embedding,
                valid_from_ms,
                ingested_at_ms,
                importance,
            ),
            StagedWalOp::InvalidateMemory { id, invalid_at_ms } => {
                let _ = self.invalidate_memory(&id, invalid_at_ms)?;
                Ok(())
            }
            StagedWalOp::AddMemoryEdge {
                from_id,
                relation,
                to_id,
            } => {
                // Replay neither charges the store budget nor appends, so this cannot fail
                // here; propagate anyway rather than discard a result.
                let _ = self.add_memory_edge(&from_id, &relation, &to_id)?;
                Ok(())
            }
            StagedWalOp::IngestSensorFrame {
                episode_id,
                ts,
                modality,
                vals,
            } => self.ingest_sensor_frame(&episode_id, ts, &modality, vals),
            StagedWalOp::CompactionTurn {
                trace_id,
                tenant_id,
                parent_hash,
                role,
                content,
                tool_name,
            } => {
                let _ = self.compaction_ledger.append_turn(
                    &trace_id,
                    &tenant_id,
                    parent_hash,
                    &role,
                    &content,
                    tool_name.as_deref(),
                )?;
                Ok(())
            }
            StagedWalOp::CompactionSummary(request) => {
                self.record_compaction_val(&request)?;
                Ok(())
            }
            StagedWalOp::CompactionEdge(rec) => {
                let _ = self.compaction_ledger.record_compaction(*rec)?;
                Ok(())
            }
            StagedWalOp::CompactionHead {
                trace_id,
                tenant_id,
                head,
            } => self
                .compaction_ledger
                .record_trace_head(&trace_id, &tenant_id, head),
            #[cfg(not(target_arch = "wasm32"))]
            StagedWalOp::FlightState(mut bytes) => {
                let state = EdgeFlightRecorder::decode_state(&bytes, Some(&self.flight_recorder), self.is_encrypted());
                if self.is_encrypted() {
                    xchacha20::zeroize_bytes(&mut bytes);
                }
                self.flight_recorder = state?;
                self.capacity.recorder_bytes = self.flight_recorder.durable_bytes()?;
                Ok(())
            }
            #[cfg(not(target_arch = "wasm32"))]
            StagedWalOp::FlightAck(id) => {
                self.flight_recorder.ack_uploaded(id);
                self.capacity.recorder_bytes = self.flight_recorder.durable_bytes()?;
                Ok(())
            }
            #[cfg(not(target_arch = "wasm32"))]
            StagedWalOp::FlightNack(id) => {
                // A replayed drain already starts pending. Handle live imports too.
                self.flight_recorder.reclaim_in_flight(id);
                Ok(())
            }
            StagedWalOp::CompactionDelta(ledger) => {
                let _ = self.compaction_ledger.merge_delta(&ledger)?;
                Ok(())
            }
            StagedWalOp::SyncMerkleNode {
                hash,
                parent,
                depth,
                role,
                content,
                raw_len,
                token_est,
            } => {
                // Same fields the sync apply stored. The content blob is BLAKE3(content),
                // which is the hash the apply verified for this node's content.
                if !self.merkle_nodes.contains_key(&hash) {
                    let role_id = self.strings.intern(&role);
                    let (content_blob, _) = self.chunks.put(content.as_bytes());
                    self.merkle_nodes.insert(
                        hash,
                        MerkleNode {
                            parent,
                            depth,
                            role_id,
                            content_blob,
                            raw_len,
                            token_est,
                            ref_count: 1,
                        },
                    );
                }
                Ok(())
            }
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
    ) {
        self.capacity.inline_bytes +=
            (span_id.len() + meta.parent_span_id.as_ref().map_or(0, String::len)) as u64;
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
        if let Some(index) = self.bm25.get_mut() {
            index.index_span(&self.spans[idx], &self.strings, &self.chunks, &self.merkle_nodes);
        }
        self.trace_spans.get_or_insert_default(trace_id).push(idx);
    }

    fn checkpoint_pending(&self) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.native_wal.as_ref().is_some_and(|nw| nw.checkpoint_pending)
        }
        #[cfg(target_arch = "wasm32")]
        {
            false
        }
    }

    /// Save a persistent `.tedge` snapshot (including the parent directory sync on Unix)
    /// before truncating `.tedge.wal`, or reset the WAL buffer for an in-memory database.
    /// After rename, an error leaves the installed snapshot's epoch and watermark active.
    /// The next WAL append retries the directory sync and WAL reset before writing.
    pub fn checkpoint(&mut self) -> Result<EdgeCheckpointReport> {
        self.checkpoint_inner(true)
    }

    // Pass `truncate_wal = false` only right after this handle's own checkpoint() truncated
    // and synced the WAL, with no append since. An empty WAL file alone does not show that
    // its truncation is durable.
    fn checkpoint_inner(&mut self, truncate_wal: bool) -> Result<EdgeCheckpointReport> {
        #[cfg(not(target_arch = "wasm32"))]
        if self.wal_last_error.is_some()
            && let Some(nw) = &mut self.native_wal
        {
            // A short write or failed sync can advance our cursor without advancing
            // the counter. Never adopt the file length: it includes other writers' bytes.
            self.wal_bytes_since_checkpoint = nw.file.stream_position()?;
        }
        self.capacity.checkpoint_attempts = self.capacity.checkpoint_attempts.saturating_add(1);
        let cleared_bytes = self.wal_bytes_since_checkpoint;
        let cleared_frames = self.wal_frames_since_checkpoint;
        let prev_checkpoint_wal_seq = self.checkpoint_wal_seq;
        let prev_wal_encryption_epoch = self.wal_encryption_epoch;
        let prev_wal_pair = self.wal_pair;
        self.checkpoint_wal_seq = self.checkpoint_wal_seq.max(self.wal_seq);
        // On retry the retained WAL must still be at most one epoch behind the snapshot.
        if !self.checkpoint_pending() {
            if self.encryption_key.is_some() {
                self.wal_encryption_epoch = self.wal_encryption_epoch.saturating_add(1);
            } else if self.edge_format_level >= EDGE_FORMAT_LEVEL_WAL_PAIRING {
                self.bind_wal_identity();
                self.wal_pair.plain_epoch = self.wal_pair.plain_epoch.saturating_add(1);
            }
        }
        let mut post_ckpt_digest = None;
        if self.encryption_key.is_none()
            && self.edge_format_level >= EDGE_FORMAT_LEVEL_WAL_PAIRING
        {
            self.wal_pair.base_digest_set = false;
            self.wal_pair.mid_snap_active = false;
            self.wal_pair.self_digest_set = false;
            let mut d = [0u8; 16];
            if self.to_plaintext_raw(false, Some(&mut d)).is_ok() {
                post_ckpt_digest = Some(d);
            }
        }

        // Blobs a sync added go into this snapshot. Once it is durable, put_blob may log
        // them by reference again; until then keep logging them by value.
        let snapshotted_blobs = std::mem::take(&mut self.sync_unlogged_blobs);
        #[cfg(not(target_arch = "wasm32"))]
        let snapshot = match &self.native_wal {
            Some(nw) => self.install_snapshot(&nw.snapshot.path, Some(&nw.wal.path)),
            None => self.to_bytes().map(|b| b.len()),
        };
        #[cfg(target_arch = "wasm32")]
        let snapshot = self.to_bytes().map(|b| b.len());
        let snapshot_bytes = match snapshot {
            Ok(written) => written,
            Err(e) => {
                self.checkpoint_wal_seq = prev_checkpoint_wal_seq;
                self.wal_encryption_epoch = prev_wal_encryption_epoch;
                self.wal_pair = prev_wal_pair;
                self.sync_unlogged_blobs.extend_from(snapshotted_blobs);
                #[cfg(not(target_arch = "wasm32"))]
                if self.native_wal.is_some() {
                    self.wal_last_error = Some(e.to_string());
                }
                return Err(e);
            }
        };

        // Direct recorder changes made after a failed directory sync must remain
        // dirty when a later append finishes this already-installed snapshot.
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.recorder_dirty = false;
        }
        if let Err(e) = self.finish_checkpoint(truncate_wal) {
            self.sync_unlogged_blobs.extend_from(snapshotted_blobs);
            return Err(e);
        }
        if let Some(d) = post_ckpt_digest {
            let ep = self.wal_pair.plain_epoch;
            let ck = self.checkpoint_wal_seq;
            self.set_wal_base(d, ep, ck);
        }
        self.capacity.retry_at = 0;
        Ok(EdgeCheckpointReport {
            snapshot_bytes,
            wal_bytes_cleared: cleared_bytes,
            wal_frames_cleared: cleared_frames,
            total_checkpoints: self.wal_total_checkpoints,
        })
    }

    fn finish_checkpoint(&mut self, truncate_wal: bool) -> Result<()> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(ref mut nw) = self.native_wal {
            nw.checkpoint_pending = true;
            #[cfg(unix)]
            if let Err(e) = sync_snapshot_parent(&nw.snapshot.path) {
                self.wal_last_error = Some(e.to_string());
                return Err(e);
            }
            if truncate_wal {
                // A change during rename must still prevent truncation. The published
                // snapshot can't be rolled back here, so surface the error in WAL stats.
                if let Err(e) = nw.truncate_checked(self.wal_bytes_since_checkpoint) {
                    self.wal_last_error = Some(e.to_string());
                    return Err(e);
                }
                #[cfg(all(test, unix))]
                tests::WAL_RESETS.set(tests::WAL_RESETS.get() + 1);
            }
            nw.wal_poisoned = false;
            nw.checkpoint_pending = false;
        }
        #[cfg(target_arch = "wasm32")]
        let _ = truncate_wal;
        self.wal_buf.clear();
        self.wal_bytes_since_checkpoint = 0;
        self.wal_frames_since_checkpoint = 0;
        self.wal_pair.base_digest_set = false;
        self.wal_pair.mid_snap_active = false;
        self.wal_pair.self_digest_set = false;
        self.wal_last_error = None;
        self.wal_total_checkpoints = self.wal_total_checkpoints.saturating_add(1);
        Ok(())
    }

    // ── 12. Bidirectional BLAKE3 Merkle-Hash Delta Sync (`Edge <-> Cloud`) ───────────────────────

    /// Build a compact sync manifest advertising all locally stored BLAKE3 chunk hashes,
    /// Merkle conversation heads, span IDs, memory IDs, and monotonic sync sequence.
    #[inline(never)]
    pub fn sync_manifest(&self) -> EdgeSyncManifest {
        let mut chunk_hashes = Vec::with_capacity(self.chunks.chunks.len());
        for h in self.chunks.chunks.keys() {
            chunk_hashes.push(hex_encode(h));
        }
        heapsort_ord(&mut chunk_hashes);

        let mut head_set = Hash32Set::new();
        let mut span_ids = Vec::with_capacity(self.spans.len());
        let mut span_hashes = Vec::with_capacity(self.spans.len());
        for s in &self.spans {
            if let Some(h) = s.prompt_head_hash {
                head_set.insert(h);
            }
            span_ids.push(s.span_id.clone());
            span_hashes.push(hex_encode(&self.canonical_span_hash(s)));
        }
        let mut merkle_heads = Vec::with_capacity(head_set.len());
        for h in head_set.keys() {
            merkle_heads.push(hex_encode(h));
        }
        heapsort_ord(&mut merkle_heads);

        let mut memory_ids = Vec::with_capacity(self.memories.len());
        for k in self.memories.keys() {
            memory_ids.push(k.clone());
        }
        heapsort_ord(&mut memory_ids);
        let mut memory_hashes = Vec::with_capacity(memory_ids.len());
        for id in &memory_ids {
            memory_hashes.push(hex_encode(
                &self.canonical_memory_hash(&self.memories[id.as_str()], &[]),
            ));
        }

        let mut blob_hashes = Vec::with_capacity(self.chunks.blobs.len());
        for h in self.chunks.blobs.keys() {
            blob_hashes.push(hex_encode(h));
        }
        heapsort_ord(&mut blob_hashes);

        let mut edge_hashes = Vec::with_capacity(self.memory_edges.len());
        for e in &self.memory_edges {
            edge_hashes.push(hex_encode(&self.memory_edge_hash(e)));
        }

        EdgeSyncManifest {
            span_hashes,
            memory_hashes,
            edge_hashes,
            blob_hashes,
            chunk_hashes,
            merkle_heads,
            span_ids,
            memory_ids,
            sync_seq: self.next_seq,
        }
    }

    fn ensure_blob_recipe_present(&mut self, blob_hash: [u8; 32]) -> Result<()> {
        if self.chunks.blobs.contains_key(&blob_hash) {
            return Ok(());
        }
        if self.wal_enabled && !self.wal_replaying {
            // Only sync apply calls this. The recipe it adds has no WAL record of its own.
            self.sync_unlogged_blobs.insert(blob_hash);
        }
        if let Some(ch) = self.chunks.chunks.get(&blob_hash) {
            let raw_len = ch.raw_len as u64;
            self.chunks.recipe_refs += 1;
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
        Err(corrupt("sync delta references missing blob"))
    }

    /// Atomically verify and idempotently apply an incoming `EdgeSyncDelta`.
    /// Strictly 2-phase atomic: validates ALL chunks, blob recipes (`BLAKE3(concat(chunks)) == bh`),
    /// Merkle nodes (`TEDG-NODE\0` BLAKE3 + parent existence + acyclicity), spans (deduping within
    /// the delta + blob references), and memories (blob references + finite vectors) BEFORE mutating
    /// any state in `self`. With a WAL, the page's frames (memories, edges, one per inserted Merkle
    /// node, spans) are appended as one batch before that, so an Err leaves both unchanged.
    #[inline(never)]
    pub fn apply_sync_delta(&mut self, delta: &EdgeSyncDelta) -> Result<EdgeSyncApplyResult> {
        delta.check_page()?;
        if delta
            .chunks
            .len()
            .max(delta.blobs.len())
            .max(delta.merkle_nodes.len())
            .max(delta.spans.len())
            .max(delta.memories.len())
            .max(delta.memory_edges.len())
            > MAX_SYNC_DELTA_ITEMS
        {
            return Err(too_large("sync delta item count exceeds safety cap"));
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

        // Pre-check cumulative declared raw chunk bytes before decompressing any chunk so a
        // multi-chunk decompression bomb is rejected in O(N) with zero wasted RAM.
        let mut declared_total_raw_bytes: usize = 0;
        for ch in &delta.chunks {
            if ch.raw_len > MAX_STORED_CHUNK_RAW_BYTES {
                return Err(too_large("sync chunk raw_len exceeds cap"));
            }
            declared_total_raw_bytes = declared_total_raw_bytes
                .checked_add(ch.raw_len as usize)
                .ok_or_else(|| {
                    too_large("sync delta cumulative raw bytes overflowed usize")
                })?;
            if declared_total_raw_bytes > MAX_EDGE_SNAPSHOT_BYTES {
                return Err(too_large("sync delta cumulative decompressed bytes exceed cap"));
            }
        }

        let mut verified_chunks: Vec<VerifiedSyncChunk> = Vec::with_capacity(delta.chunks.len());
        let mut chunk_idx: HashMap<[u8; 32], usize> = HashMap::with_capacity(delta.chunks.len());
        for ch in &delta.chunks {
            let expected = parse_hash32(&ch.hash)?;
            let raw = lz4::decompress_bounded(&ch.lz4_bytes, ch.raw_len as usize)?;
            if raw.len() != ch.raw_len as usize {
                return Err(corrupt("sync chunk decompressed length mismatch"));
            }
            if blake3::hash(&raw) != expected {
                return Err(corrupt("sync chunk BLAKE3 hash mismatch"));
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

        let read_stored = |ch: &[u8; 32]| -> Result<Vec<u8>> {
            let stored = self
                .chunks
                .chunks
                .get(ch)
                .ok_or_else(|| corrupt("sync blob missing chunk"))?;
            let dec = lz4::decompress_bounded(&stored.compressed, stored.raw_len as usize)?;
            if dec.len() != stored.raw_len as usize {
                return Err(corrupt("stored chunk length mismatch"));
            }
            Ok(dec)
        };

        let empty_blob_hash = blake3::hash(b"");
        let mut parsed_blobs: Vec<([u8; 32], u64, Vec<[u8; 32]>)> =
            Vec::with_capacity(delta.blobs.len());
        let mut blob_idx: HashMap<[u8; 32], usize> = HashMap::with_capacity(delta.blobs.len());
        for b in &delta.blobs {
            let bh = parse_hash32(&b.hash)?;
            if b.raw_len > MAX_EDGE_SNAPSHOT_BYTES as u64 {
                return Err(too_large("sync blob exceeds snapshot cap"));
            }
            if b.chunk_hashes.len() > MAX_SYNC_DELTA_ITEMS {
                return Err(too_large("sync blob chunk count exceeds cap"));
            }
            let mut chs = Vec::with_capacity(b.chunk_hashes.len());
            let mut hasher = Blake3Hasher::new();
            let mut sum_len = 0u64;
            for ch_hex in &b.chunk_hashes {
                let ch = parse_hash32(ch_hex)?;
                let len = if let Some(&ci) = chunk_idx.get(&ch) {
                    let raw = &verified_chunks[ci].raw;
                    hasher.update(raw);
                    raw.len()
                } else {
                    let dec = read_stored(&ch)?;
                    hasher.update(&dec);
                    dec.len()
                };
                sum_len = sum_len
                    .checked_add(len as u64)
                    .ok_or_else(|| too_large("sync blob length overflow"))?;
                chs.push(ch);
            }
            if sum_len != b.raw_len {
                return Err(corrupt("sync blob declared length mismatch"));
            }
            if hasher.finalize() != bh {
                return Err(corrupt("sync blob BLAKE3 hash mismatch"));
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
                    } else {
                        out.extend_from_slice(&read_stored(ch)?);
                    }
                }
                return Ok(out);
            }
            if let Some(&ci) = chunk_idx.get(bh) {
                return Ok(verified_chunks[ci].raw.clone());
            }
            if *bh == empty_blob_hash {
                return Ok(Vec::new());
            }
            if self.chunks.chunks.contains_key(bh) {
                return read_stored(bh);
            }
            Err(corrupt("sync delta references missing blob"))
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
                    return Err(corrupt("conflicting duplicate sync Merkle node"));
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

        let mut verified_acyclic = Hash32Set::with_capacity(parsed_nodes.len());
        let mut visiting = Hash32Set::new();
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
                    return Err(corrupt("sync Merkle node cycle detected"));
                }
                steps += 1;
                if steps > 100_000 {
                    return Err(corrupt("sync Merkle-DAG depth limit exceeded"));
                }
                if let Some(&ni) = node_idx.get(&h) {
                    curr = parsed_nodes[ni].parent;
                } else if let Some(existing) = self.merkle_nodes.get(&h) {
                    curr = existing.parent;
                } else {
                    return Err(corrupt("sync Merkle node missing parent"));
                }
            }
            visiting.drain_into(&mut verified_acyclic);
        }

        for pn in &parsed_nodes {
            let n = &delta.merkle_nodes[pn.src_idx];
            let content_bytes = read_blob_phase1(&pn.content_blob)?;
            if std::str::from_utf8(&content_bytes).is_err() {
                return Err(corrupt("sync Merkle node content is not UTF-8"));
            }
            if compute_merkle_node_hash(pn.parent, &n.role, &content_bytes) != pn.hash {
                return Err(corrupt("sync Merkle node BLAKE3 hash mismatch"));
            }
        }

        // Pre-validate all spans & deduplicate duplicate `span_id`s both against `self` AND within `delta`
        let opt_blob = |h: &Option<String>| -> Result<Option<[u8; 32]>> {
            match h {
                Some(x) if !x.is_empty() => Ok(Some(parse_hash32(x)?)),
                _ => Ok(None),
            }
        };
        let mut seen_span_ids: HashMap<[u8; 32], usize> = HashMap::new();
        if !delta.spans.is_empty() {
            // Only a duplicate needs two canonical hashes. Indexing positions
            // avoids hashing every local row on every incoming page.
            for (i, span) in self.spans.iter().enumerate() {
                seen_span_ids
                    .entry(blake3::hash(span.span_id.as_bytes()))
                    .or_insert(i);
            }
        }
        let mut validated_spans: Vec<(usize, [Option<[u8; 32]>; 6])> =
            Vec::with_capacity(delta.spans.len());
        let mut spans_skipped = 0usize;
        for (src_i, s) in delta.spans.iter().enumerate() {
            if !s.latency_ms.is_finite() || !s.cost_usd.is_finite() {
                return Err(inv_arg("sync span metrics must be finite"));
            }
            let hashes = [
                opt_blob(&s.tool_args_blob)?,
                opt_blob(&s.tool_result_blob)?,
                opt_blob(&s.error_blob)?,
                opt_blob(&s.output_blob)?,
                opt_blob(&s.attrs_blob)?,
                opt_blob(&s.prompt_head_hash)?,
            ];
            // Local indices precede those already validated in this page.
            let slot = self.spans.len() + validated_spans.len();
            let prior = *seen_span_ids
                .entry(blake3::hash(s.span_id.as_bytes()))
                .or_insert(slot);
            if prior != slot {
                let old = if prior < self.spans.len() {
                    self.canonical_span_hash(&self.spans[prior])
                } else {
                    let (idx, fields) = validated_spans[prior - self.spans.len()];
                    Self::wire_span_hash(&delta.spans[idx], fields)
                };
                if old != Self::wire_span_hash(s, hashes) {
                    return Err(inv_arg(&concat2("sync span_id conflict: ", &s.span_id)));
                }
                spans_skipped += 1;
                continue;
            }
            if let Some(head) = hashes[5]
                && !node_idx.contains_key(&head) && !self.merkle_nodes.contains_key(&head)
            {
                return Err(corrupt("sync span references missing Merkle head"));
            }
            for b in hashes[..5].iter().copied().flatten() {
                if !blob_available(&b) {
                    return Err(corrupt("sync span references missing blob"));
                }
            }
            validated_spans.push((src_i, hashes));
        }

        // Pre-validate all memories (hashes, blob existence, finite importance, finite embeddings)
        let mut validated_memories: Vec<(usize, Option<[u8; 32]>)> =
            Vec::with_capacity(delta.memories.len());
        for (src_i, m) in delta.memories.iter().enumerate() {
            if m.id.is_empty() {
                return Err(inv_arg("memory id must not be empty"));
            }
            if !m.importance.is_finite() {
                return Err(inv_arg("importance must be finite"));
            }
            let content_blob = if m.content_override.is_some() {
                None
            } else {
                let bh = parse_hash32(&m.content_blob)?;
                if !blob_available(&bh) {
                    return Err(corrupt("sync memory references missing blob"));
                }
                if std::str::from_utf8(&read_blob_phase1(&bh)?).is_err() {
                    return Err(corrupt("sync memory content is not UTF-8"));
                }
                Some(bh)
            };
            if let Some(ref emb) = m.embedding {
                validate_vector(emb)?;
            }
            validated_memories.push((src_i, content_blob));
        }

        // ── Phase 1b: decide every change and encode its WAL frames (still ZERO mutation) ──
        // A delta logs one frame per memory write, edge and span. Build the whole batch here
        // and admit it before anything changes, so a refusal (store budget or WAL limit)
        // leaves memory and the WAL exactly as they were.
        let log = self.wal_enabled && !self.wal_replaying;
        let blob_text = |h: &[u8; 32]| -> Option<String> {
            read_blob_phase1(h)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
        };
        let mut frames: Vec<(u8, Vec<u8>)> = Vec::new();

        // LWW conflict resolution for memories (`ingested_at_ms` / `valid_until_ms`). A later
        // duplicate in this delta is compared with the earlier winner, as in one-by-one apply.
        let mut memory_winners: HashMap<[u8; 32], usize> = HashMap::new();
        let mut memory_orders: Vec<SyncMemoryOrder<'_>> = Vec::with_capacity(validated_memories.len());
        // (index in `delta.memories`, content blob, id already present)
        let mut memory_plan: Vec<(usize, [u8; 32], bool)> =
            Vec::with_capacity(validated_memories.len());
        for &(src_i, parsed_bh) in &validated_memories {
            let m = &delta.memories[src_i];
            let content_blob = match (&m.content_override, parsed_bh) {
                (Some(txt), _) => blake3::hash(txt.as_bytes()),
                (None, Some(bh)) => bh,
                (None, None) => return Err(corrupt("sync memory references missing blob")),
            };
            // An invalidation retains its write version. Resolve simultaneous writes
            // in the same order on both peers, matching canonical_memory_hash fields.
            let new_order = (
                m.ingested_at_ms,
                m.valid_until_ms,
                content_blob,
                m.user_id.as_str(),
                m.valid_from_ms,
                canon_f32_bits(m.importance.clamp(0.0, 1.0)),
                m.embedding.as_ref().map(|v| v.len() as u32),
            );
            let mid_hash = blake3::hash(m.id.as_bytes());
            let prior = memory_winners
                .get(&mid_hash)
                .map(|&idx| memory_orders[idx])
                .or_else(|| {
                    self.memories.get(m.id.as_str()).map(|old| {
                        (
                            old.ingested_at_ms,
                            old.valid_until_ms,
                            old.content_blob,
                            self.strings.resolve(old.user_id_str),
                            old.valid_from_ms,
                            canon_f32_bits(old.importance),
                            old.vec_hash
                                .and_then(|h| self.vector_pool.get(&h))
                                .map(|sv| sv.dim),
                        )
                    })
                });
            if prior.is_some_and(|old| new_order <= old) {
                continue;
            }
            if log {
                let content = match &m.content_override {
                    Some(txt) => txt.clone(),
                    None => blob_text(&content_blob)
                        .ok_or_else(|| corrupt("sync memory content is not UTF-8"))?,
                };
                let mut p = Vec::with_capacity(64 + content.len());
                write_str(&mut p, &m.id);
                write_str(&mut p, &m.user_id);
                write_str(&mut p, &content);
                if let Some(ref emb) = m.embedding {
                    p.push(1u8);
                    write_f32_slice(&mut p, emb);
                } else {
                    p.push(0u8);
                }
                v_enc(m.valid_from_ms, &mut p);
                v_enc(m.ingested_at_ms, &mut p);
                write_f32(&mut p, m.importance.clamp(0.0, 1.0));
                frames.push((WAL_OP_REMEMBER, p));
                if let Some(vu) = m.valid_until_ms {
                    let mut pi = Vec::with_capacity(16 + m.id.len());
                    write_str(&mut pi, &m.id);
                    v_enc(vu, &mut pi);
                    frames.push((WAL_OP_INVALIDATE_MEMORY, pi));
                }
            }
            if let Some(&idx) = memory_winners.get(&mid_hash) {
                memory_orders[idx] = new_order;
            } else {
                let idx = memory_orders.len();
                memory_orders.push(new_order);
                memory_winners.insert(mid_hash, idx);
            }
            memory_plan.push((src_i, content_blob, prior.is_some()));
        }
        drop(memory_winners);
        drop(memory_orders);

        // New knowledge-graph edges, deduplicated against the store and within the delta.
        let mut pending_edges = Hash32Set::new();
        let mut edge_plan: Vec<usize> = Vec::new();
        let mut edge_growth = 0usize;
        for (i, e) in delta.memory_edges.iter().enumerate() {
            let h = sync_page::edge_hash(&e.from_id, &e.relation, &e.to_id);
            if self.memory_edge_index.contains(&h) || !pending_edges.insert(h) {
                continue;
            }
            let len = e.from_id.len() + e.relation.len() + e.to_id.len();
            edge_growth += 42 + len;
            if log {
                let mut p = Vec::with_capacity(16 + len);
                write_str(&mut p, &e.from_id);
                write_str(&mut p, &e.relation);
                write_str(&mut p, &e.to_id);
                frames.push((WAL_OP_ADD_MEMORY_EDGE, p));
            }
            edge_plan.push(i);
        }

        // Every Merkle node this apply inserts gets its own frame. A page can end after
        // its nodes, before the spans. A later prefix-only ingest_messages/ingest_span frame may
        // name any of these nodes, so without this frame a reopen fails with "unknown Merkle
        // prefix". Node frames come before span frames, which name only their prompt head.
        if log {
            for pn in &parsed_nodes {
                if self.merkle_nodes.contains_key(&pn.hash) {
                    continue;
                }
                let n = &delta.merkle_nodes[pn.src_idx];
                let content = blob_text(&pn.content_blob)
                    .ok_or_else(|| corrupt("sync Merkle node content is not UTF-8"))?;
                let mut p = Vec::with_capacity(96 + n.role.len() + content.len());
                p.extend_from_slice(&pn.hash);
                write_opt_hash(&mut p, pn.parent);
                write_str(&mut p, &n.role);
                write_str(&mut p, &content);
                v_enc(n.depth as u64, &mut p);
                v_enc(n.raw_len as u64, &mut p);
                v_enc(n.token_est as u64, &mut p);
                frames.push((WAL_OP_SYNC_MERKLE_NODE, p));
            }
        }

        // Span frames carry their text, read through the phase-1 view (local state plus this
        // delta), and name their prompt head only. Phase 1 checked that the head is stored or
        // in this delta; a new node has its own frame above and every stored one is already
        // durable, so replay finds the chain. Re-logging the whole conversation in each span
        // frame made a page's WAL grow with the square of its conversation length.
        if log {
            for &(src_i, hashes) in &validated_spans {
                let s = &delta.spans[src_i];
                let [
                    tool_args_blob,
                    tool_result_blob,
                    error_blob,
                    output_blob,
                    attrs_blob,
                    prompt_head_hash,
                ] = hashes;
                let text = |h: Option<[u8; 32]>| h.and_then(|b| blob_text(&b));
                let attrs = match text(attrs_blob).map(|a| json::parse(&a)) {
                    Some(Ok(JsonValue::Object(map))) => map,
                    _ => BTreeMap::new(),
                };
                let meta = EdgeSpanMeta {
                    span_id: Some(s.span_id.clone()),
                    parent_span_id: s.parent_span_id.clone(),
                    name: Some(s.name.clone()),
                    kind: Some(s.kind.clone()),
                    model: s.model.clone(),
                    tool_name: s.tool_name.clone(),
                    tool_args: text(tool_args_blob),
                    tool_result: text(tool_result_blob),
                    status: Some(s.status.clone()),
                    error_message: text(error_blob),
                    timestamp_ms: s.timestamp_ms,
                    latency_ms: s.latency_ms,
                    input_tokens: s.input_tokens,
                    output_tokens: s.output_tokens,
                    cost_usd: s.cost_usd,
                    output_text: text(output_blob),
                    attrs,
                };
                frames.push((
                    WAL_OP_INGEST_SPAN,
                    encode_wal_span_payload(
                        &s.span_id,
                        &s.trace_id,
                        s.timestamp_ms,
                        &meta,
                        None,
                        prompt_head_hash,
                    ),
                ));
            }
        }

        // Store budget for limited stores, charged before any change. New edges are part of
        // the same estimate.
        if self.limited_store() {
            let raw = delta.to_json().to_canonical_string();
            if raw.len() > MAX_EDGE_SNAPSHOT_BYTES {
                return Err(too_large("WAL sync delta exceeds decompressed size cap"));
            }
            let fixed = 96 * (delta.chunks.len() + delta.blobs.len() + delta.memory_edges.len())
                + 256 * delta.merkle_nodes.len()
                + 1024 * validated_spans.len()
                + 512 * validated_memories.len();
            let vectors = delta
                .memories
                .iter()
                .map(|m| m.embedding.as_ref().map_or(0, |v| v.len() * 6))
                .sum::<usize>();
            self.admit(Self::blob_growth(raw.len()) + fixed + vectors + edge_growth)?;
        }

        drop(chunk_idx);
        drop(blob_idx);
        drop(node_idx);
        drop(verified_acyclic);
        drop(visiting);
        drop(seen_span_ids);

        // ── Phase 2: log the whole batch, then idempotently commit to `self` ──
        // The batch is admitted against the WAL limit as a unit and a failed frame cuts the
        // WAL back to its prior length, so an Err here means nothing was logged or applied.
        self.append_wal_batch_no_checkpoint(&frames)?;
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
            if log {
                // No frame of this batch logs a recipe by itself; see put_blob.
                self.sync_unlogged_blobs.insert(bh);
            }
            self.chunks.recipe_refs += chs.len() as u64;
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

            let idx = self.spans.len();
            self.capacity.inline_bytes += (s.span_id.len() + s.parent_span_id.as_ref().map_or(0, String::len)) as u64;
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
            if let Some(index) = self.bm25.get_mut() {
                index.index_span(&self.spans[idx], &self.strings, &self.chunks, &self.merkle_nodes);
            }
            self.trace_spans.get_or_insert_default(s.trace_id.clone()).push(idx);
            res.spans_inserted += 1;
        }

        // Memory LWW winners were decided in phase 1b; every delta memory still advances the
        // write clock, as before.
        for &(src_i, _) in &validated_memories {
            self.memory_clock_ms = self
                .memory_clock_ms
                .max(delta.memories[src_i].ingested_at_ms);
        }
        for (src_i, content_blob, was_existing) in memory_plan {
            let m = &delta.memories[src_i];
            if let Some(ref txt) = m.content_override {
                let _ = self.chunks.put(txt.as_bytes());
            } else {
                self.ensure_blob_recipe_present(content_blob)?;
            }
            if !was_existing {
                self.capacity.inline_bytes += m.id.len() as u64;
            }
            let vec_hash = m
                .embedding
                .as_deref()
                .map(|emb| self.vector_pool.intern(emb, self.store_exact_f32));
            let user_id_str = self.strings.intern(&m.user_id);
            if let Some(index) = self.bm25.get_mut() {
                index.index_memory(&self.chunks, &m.id, &m.user_id, content_blob);
            }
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
            if was_existing {
                res.memories_updated += 1;
            } else {
                res.memories_inserted += 1;
            }
        }

        for i in edge_plan {
            let e = &delta.memory_edges[i];
            self.insert_memory_edge(&e.from_id, &e.relation, &e.to_id);
            res.edges_inserted += 1;
        }

        self.next_seq = self.next_seq.max(delta.sync_seq);
        // The delta is durable and applied; a checkpoint failure is reported through
        // `wal_stats()` and never turns this call into an error.
        if !frames.is_empty() {
            self.maybe_auto_checkpoint();
        }
        Ok(res)
    }

    #[inline(never)]
    fn opt_hex(h: Option<[u8; 32]>) -> Option<String> {
        h.map(|x| hex_encode(&x))
    }

    #[inline(never)]
    fn node_to_sync(&self, h: [u8; 32], n: &MerkleNode) -> EdgeSyncMerkleNode {
        EdgeSyncMerkleNode {
            hash: hex_encode(&h),
            parent: Self::opt_hex(n.parent),
            depth: n.depth,
            role: self.strings.resolve(n.role_id).to_string(),
            content_blob: hex_encode(&n.content_blob),
            raw_len: n.raw_len,
            token_est: n.token_est,
        }
    }

    #[inline(never)]
    fn span_to_sync(&self, s: &InternalSpan) -> EdgeSyncSpan {
        EdgeSyncSpan {
            span_id: s.span_id.clone(),
            trace_id: self.strings.resolve(s.trace_id_str).to_string(),
            parent_span_id: s.parent_span_id.clone(),
            name: self.strings.resolve(s.name_id).to_string(),
            kind: self.strings.resolve(s.kind_id).to_string(),
            model: s.model_id.map(|id| self.strings.resolve(id).to_string()),
            tool_name: s.tool_name_id.map(|id| self.strings.resolve(id).to_string()),
            tool_args_blob: Self::opt_hex(s.tool_args_blob),
            tool_result_blob: Self::opt_hex(s.tool_result_blob),
            status: self.strings.resolve(s.status_id).to_string(),
            error_blob: Self::opt_hex(s.error_blob),
            timestamp_ms: s.timestamp_ms,
            latency_ms: s.latency_ms,
            input_tokens: s.input_tokens,
            output_tokens: s.output_tokens,
            cost_usd: s.cost_usd,
            prompt_head_hash: Self::opt_hex(s.prompt_head_hash),
            output_blob: Self::opt_hex(s.output_blob),
            attrs_blob: Self::opt_hex(s.attrs_blob),
        }
    }

    #[inline(never)]
    fn memory_to_sync(&self, m: &InternalMemory) -> EdgeSyncMemory {
        EdgeSyncMemory {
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
        }
    }

    // ── 13. Content-Defined Prolly-Tree `O(d log N)` Set Reconciliation ──────────────────────────

    #[inline(never)]
    fn canonical_span_hash(&self, s: &InternalSpan) -> [u8; 32] {
        let hashes = [
            s.tool_args_blob,
            s.tool_result_blob,
            s.error_blob,
            s.output_blob,
            s.attrs_blob,
            s.prompt_head_hash,
        ];
        Self::hash_span_fields(
            [
                &s.span_id,
                self.strings.resolve(s.trace_id_str),
                self.strings.resolve(s.name_id),
                self.strings.resolve(s.kind_id),
                self.strings.resolve(s.status_id),
            ],
            [
                s.parent_span_id.as_deref(),
                s.model_id.map(|id| self.strings.resolve(id)),
                s.tool_name_id.map(|id| self.strings.resolve(id)),
            ],
            [s.timestamp_ms, s.input_tokens, s.output_tokens],
            [s.latency_ms, s.cost_usd],
            &hashes,
        )
    }

    #[inline(never)]
    fn wire_span_hash(s: &EdgeSyncSpan, hashes: [Option<[u8; 32]>; 6]) -> [u8; 32] {
        Self::hash_span_fields(
            [&s.span_id, &s.trace_id, &s.name, &s.kind, &s.status],
            [
                s.parent_span_id.as_deref(),
                s.model.as_deref(),
                s.tool_name.as_deref(),
            ],
            [s.timestamp_ms, s.input_tokens, s.output_tokens],
            [s.latency_ms, s.cost_usd],
            &hashes,
        )
    }

    #[inline(never)]
    fn hash_span_fields(
        strs: [&str; 5],
        opts: [Option<&str>; 3],
        ints: [u64; 3],
        floats: [f64; 2],
        hashes: &[Option<[u8; 32]>; 6],
    ) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"TEDG-PSPAN\0");
        hash_len_str(&mut h, strs[0]);
        hash_len_str(&mut h, strs[1]);
        hash_opt_str(&mut h, opts[0]);
        hash_len_str(&mut h, strs[2]);
        hash_len_str(&mut h, strs[3]);
        hash_opt_str(&mut h, opts[1]);
        hash_opt_str(&mut h, opts[2]);
        hash_opt_hash(&mut h, hashes[0]);
        hash_opt_hash(&mut h, hashes[1]);
        hash_len_str(&mut h, strs[4]);
        hash_opt_hash(&mut h, hashes[2]);
        h.update(&ints[0].to_le_bytes());
        h.update(&canon_f64_bits(floats[0]).to_le_bytes());
        h.update(&ints[1].to_le_bytes());
        h.update(&ints[2].to_le_bytes());
        h.update(&canon_f64_bits(floats[1]).to_le_bytes());
        hash_opt_hash(&mut h, hashes[5]);
        hash_opt_hash(&mut h, hashes[3]);
        hash_opt_hash(&mut h, hashes[4]);
        h.finalize()
    }

    #[inline(never)]
    fn canonical_memory_hash(
        &self,
        m: &InternalMemory,
        out_edges: &[(&str, &str, &str)],
    ) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"TEDG-PMEM\0");
        hash_len_str(&mut h, &m.id);
        hash_len_str(&mut h, self.strings.resolve(m.user_id_str));
        h.update(&m.content_blob);
        if let Some(vh) = m.vec_hash {
            h.update(&[1u8]);
            let dim = self.vector_pool.get(&vh).map_or(0u32, |sv| sv.dim);
            h.update(&dim.to_le_bytes());
        } else {
            h.update(&[0u8]);
        }
        h.update(&m.valid_from_ms.to_le_bytes());
        if let Some(vu) = m.valid_until_ms {
            h.update(&[1u8]);
            h.update(&vu.to_le_bytes());
        } else {
            h.update(&[0u8]);
        }
        h.update(&m.ingested_at_ms.to_le_bytes());
        h.update(&canon_f32_bits(m.importance.clamp(0.0, 1.0)).to_le_bytes());
        h.update(&(out_edges.len() as u32).to_le_bytes());
        for &(_, rel, to_id) in out_edges {
            hash_len_str(&mut h, rel);
            hash_len_str(&mut h, to_id);
        }
        h.finalize()
    }

    /// Build the deterministic BLAKE3 Prolly-Tree across all 4 sync namespaces
    /// (`chunk:<hex>`, `node:<hex>`, `span:<id>`, `mem:<id>`).
    #[inline(never)]
    pub fn prolly_sync_tree(&self) -> ProllySyncTree {
        let total = self.chunks.chunks.len()
            + self.merkle_nodes.len()
            + self.spans.len()
            + self.memories.len();
        let mut entries: Vec<(String, [u8; 32])> = Vec::with_capacity(total);

        for &h in self.chunks.chunks.keys() {
            entries.push((concat2("chunk:", &hex_encode(&h)), h));
        }
        for &h in self.merkle_nodes.keys() {
            entries.push((concat2("node:", &hex_encode(&h)), h));
        }
        for s in &self.spans {
            entries.push((concat2("span:", &s.span_id), self.canonical_span_hash(s)));
        }

        // Flat sorted edge slice merged in O(M + E log E) with BTreeMap `self.memories`
        let mut sorted_edges: Vec<(&str, &str, &str)> = self
            .memory_edges
            .iter()
            .map(|e| (e.from_id.as_str(), self.strings.resolve(e.relation_id), e.to_id.as_str()))
            .collect();
        heapsort_by(&mut sorted_edges, |a, b| a.cmp(b));
        sorted_edges.dedup();
        let mem_keys = self.memories.sorted_str_keys();
        let mut edge_pos = 0usize;
        for mk in mem_keys {
            let m = &self.memories[mk];
            while edge_pos < sorted_edges.len() && sorted_edges[edge_pos].0 < m.id.as_str() {
                edge_pos += 1;
            }
            let edge_start = edge_pos;
            while edge_pos < sorted_edges.len() && sorted_edges[edge_pos].0 == m.id.as_str() {
                edge_pos += 1;
            }
            entries.push((
                concat2("mem:", &m.id),
                self.canonical_memory_hash(m, &sorted_edges[edge_start..edge_pos]),
            ));
        }

        ProllySyncTree::from_entries(entries)
    }

    /// Return the compact `< 1 KiB` Prolly-Tree root summary (`root_hash`, `height`,
    /// `total_items`, and top-level children) for initiating `O(d log N)` reconciliation.
    pub fn prolly_sync_summary(&self) -> ProllySyncSummary {
        self.prolly_sync_tree().summary()
    }

    /// Return bounded children (for internal nodes) or leaf entries (for leaf nodes) matching
    /// `parent_hashes`. Unknown hashes are ignored and batch/response counts are strictly bounded:
    /// only the first 256 distinct hashes are looked up, so split a longer list.
    pub fn prolly_children_for_hashes(&self, parent_hashes: &[[u8; 32]]) -> Vec<ProllyNodeDetail> {
        self.prolly_sync_tree().children_for_hashes(parent_hashes)
    }

    /// Exact multi-round `O(d log N)` set reconciliation driver between two Prolly-Trees.
    pub fn prolly_reconcile_diff(
        local: &ProllySyncTree,
        remote: &ProllySyncTree,
    ) -> ProllyDiffStats {
        prolly_reconcile_diff(local, remote)
    }

    // ── 13. Context-Compaction Ledger, Dropped-Entity Forensics & Prolly Compaction Sync ───────

    /// Borrow the embedded [`EdgeCompactionLedger`].
    pub fn compaction_ledger(&self) -> &EdgeCompactionLedger {
        &self.compaction_ledger
    }

    /// Mutably borrow the embedded [`EdgeCompactionLedger`].
    pub fn compaction_ledger_mut(&mut self) -> &mut EdgeCompactionLedger {
        &mut self.compaction_ledger
    }

    fn resolve_compaction_tenant<'a>(&'a self, trace_id: &str) -> &'a str {
        self.compaction_ledger
            .trace_owners()
            .get(trace_id)
            .map(String::as_str)
            .unwrap_or("default")
    }

    /// Append a content-addressed conversation turn into the embedded compaction ledger
    /// and persist via micro-WAL (`TEDW`/`TEWE`) when WAL recording is enabled.
    pub fn record_compaction_turn(
        &mut self,
        trace_id: &str,
        tenant_id: &str,
        parent_hash: Option<[u8; 32]>,
        role: &str,
        content: &str,
        tool_name: Option<&str>,
    ) -> Result<[u8; 32]> {
        let turn = EdgeTurn::new(parent_hash, role, content, tool_name.map(str::to_owned));
        let h = turn.turn_hash;
        self.compaction_ledger.validate_append_turn(trace_id, tenant_id, &turn)?;
        self.admit(self.compaction_ledger.turn_growth(trace_id, tenant_id, &turn))?;
        let log = self.wal_enabled && !self.wal_replaying;
        if log {
            let mut p = Vec::with_capacity(64 + trace_id.len() + tenant_id.len() + content.len());
            write_str(&mut p, trace_id);
            write_str(&mut p, tenant_id);
            write_opt_hash(&mut p, parent_hash);
            write_str(&mut p, role);
            write_str(&mut p, content);
            write_opt_str(&mut p, tool_name);
            self.append_wal_frame_no_checkpoint(WAL_OP_COMPACTION_TURN, &p)?;
        }
        self.compaction_ledger.commit_turn(trace_id, tenant_id, turn);
        if log {
            self.maybe_auto_checkpoint();
        }
        Ok(h)
    }

    /// Record a validated, cycle-free compaction edge into the embedded compaction ledger
    /// and persist via micro-WAL (`TEDW`/`TEWE`) when WAL recording is enabled.
    pub fn record_compaction_edge(
        &mut self,
        record: EdgeCompactionRecord,
    ) -> Result<EdgeCompactionRecord> {
        let (saved, exists) = self.compaction_ledger.validate_compaction_record(record, false)?;
        if exists {
            return Ok(saved);
        }
        let log = self.wal_enabled && !self.wal_replaying;
        let mut p = Vec::with_capacity(128 + saved.compacted_turn_hashes.len() * 32);
        saved.encode_into(&mut p)?;
        let owner = self.compaction_ledger.trace_growth(&saved.trace_id, &saved.tenant_id, false);
        self.admit(p.len() + owner)?;
        if log {
            self.append_wal_frame_no_checkpoint(WAL_OP_COMPACTION_EDGE, &p)?;
        }
        self.compaction_ledger.commit_compaction(saved.clone())?;
        if log {
            self.maybe_auto_checkpoint();
        }
        Ok(saved)
    }

    /// Explicitly update the latest head hash for `(trace_id, tenant_id)` in the compaction
    /// ledger and persist via micro-WAL (`TEDW`/`TEWE`) when WAL recording is enabled.
    pub fn record_compaction_head(
        &mut self,
        trace_id: &str,
        tenant_id: &str,
        head: [u8; 32],
    ) -> Result<()> {
        self.compaction_ledger
            .validate_record_trace_head(trace_id, tenant_id, head)?;
        self.admit(self.compaction_ledger.trace_growth(trace_id, tenant_id, true))?;
        let log = self.wal_enabled && !self.wal_replaying;
        if log {
            let mut p = Vec::with_capacity(48 + trace_id.len() + tenant_id.len());
            write_str(&mut p, trace_id);
            write_str(&mut p, tenant_id);
            p.extend_from_slice(&head);
            self.append_wal_frame_no_checkpoint(WAL_OP_COMPACTION_HEAD, &p)?;
        }
        self.compaction_ledger
            .commit_trace_head(trace_id, tenant_id, head);
        if log {
            self.maybe_auto_checkpoint();
        }
        Ok(())
    }

    /// Record a compaction turn, compaction edge, or trace head from a JSON request string.
    #[inline(never)]
    pub fn record_compaction_json(&mut self, req_json: &str) -> Result<String> {
        let val = json::parse(req_json)?;
        Ok(self.record_compaction_val(&val)?.to_canonical_string())
    }

    #[inline(never)]
    pub(crate) fn record_compaction_val(&mut self, val: &JsonValue) -> Result<JsonValue> {
        let obj = val
            .as_object()
            .ok_or_else(|| inv_arg("compaction request must be a JSON object"))?;
        let trace_id = val
            .get("trace_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| inv_arg("trace_id"))?;
        let tenant_id = val
            .get("tenant_id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("default");
        let kind = val.get("kind").and_then(JsonValue::as_str).unwrap_or_else(|| {
            if obj.contains_key("compacted_turn_hashes") {
                "edge"
            } else if obj.contains_key("head_hash") && !obj.contains_key("content") {
                "head"
            } else {
                "turn"
            }
        });
        match kind {
            "turn" => {
                let role = val.get("role").and_then(JsonValue::as_str).unwrap_or("user");
                let content = val
                    .get("content")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| inv_arg("content"))?;
                let parent_hash = j_opt_hash32(val, "parent_hash")?;
                let tool_name = val.get("tool_name").and_then(JsonValue::as_str);
                let h = self.record_compaction_turn(
                    trace_id,
                    tenant_id,
                    parent_hash,
                    role,
                    content,
                    tool_name,
                )?;
                let approx_tokens = self
                    .compaction_ledger
                    .get_turn(&h)
                    .map_or(0, |t| t.approx_tokens);
                let mut m = BTreeMap::new();
                j_strs(
                    &mut m,
                    &[
                        ("kind", "turn"),
                        ("trace_id", trace_id),
                        ("tenant_id", tenant_id),
                        ("turn_hash", &hex_encode(&h)),
                    ],
                );
                j_set(
                    &mut m,
                    "parent_hash",
                    parent_hash.map_or(JsonValue::Null, |p| JsonValue::String(hex_encode(&p))),
                );
                j_int(&mut m, "approx_tokens", approx_tokens as i64);
                Ok(JsonValue::Object(m))
            }
            "edge" => self.record_compaction_edge_val(val, obj, trace_id, tenant_id),
            "head" => {
                let head_str = val
                    .get("head_hash")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| inv_arg("head_hash"))?;
                let head = parse_hash32(head_str)?;
                self.record_compaction_head(trace_id, tenant_id, head)?;
                let mut m = BTreeMap::new();
                j_strs(
                    &mut m,
                    &[
                        ("kind", "head"),
                        ("trace_id", trace_id),
                        ("tenant_id", tenant_id),
                        ("head_hash", &hex_encode(&head)),
                    ],
                );
                Ok(JsonValue::Object(m))
            }
            _ => Err(inv_arg("unsupported compaction record kind")),
        }
    }

    #[inline(never)]
    fn record_compaction_edge_val(
        &mut self,
        val: &JsonValue,
        obj: &BTreeMap<String, JsonValue>,
        trace_id: &str,
        tenant_id: &str,
    ) -> Result<JsonValue> {
        let arr = obj
            .get("compacted_turn_hashes")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| inv_arg("missing 'compacted_turn_hashes'"))?;
        let mut compacted = Vec::with_capacity(arr.len().min(MAX_INITIAL_CAPACITY));
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| inv_arg("compacted_turn_hashes must be hex strings"))?;
            compacted.push(parse_hash32(s)?);
        }
        if compacted.is_empty() {
            return Err(inv_arg("compacted_turn_hashes must not be empty"));
        }
        let pre_head =
            j_opt_hash32(val, "pre_compaction_head")?.unwrap_or(*compacted.last().unwrap());

        // Atomic pre-computation: compute summary hash & validate BOTH summary turn and edge
        // BEFORE mutating `compaction_ledger` or writing any WAL frames!
        let pending_summary: Option<EdgeTurn>;
        let summary_hash = if let Some(sh) = j_opt_hash32(val, "summary_node_hash")? {
            pending_summary = None;
            sh
        } else if let Some(summary_content) = val.get("summary_content").and_then(JsonValue::as_str)
        {
            let s_parent = j_opt_hash32(val, "summary_parent_hash")?;
            let s_role = val
                .get("summary_role")
                .and_then(JsonValue::as_str)
                .unwrap_or("system");
            let turn = EdgeTurn::new(s_parent, s_role, summary_content, None);
            let sh = turn.turn_hash;
            self.compaction_ledger.validate_append_turn(trace_id, tenant_id, &turn)?;
            pending_summary = Some(turn);
            sh
        } else {
            return Err(inv_arg("missing 'summary_node_hash' or 'summary_content'"));
        };
        let post_first = j_opt_hash32(val, "post_compaction_first_hash")?;
        let compaction_seq = match j_strict_opt_u32(val, "compaction_seq")? {
            Some(v) => v,
            None => {
                // Sorted by sequence number.
                let edges = self
                    .compaction_ledger
                    .edges_for_trace(trace_id, tenant_id)
                    .unwrap_or_default();
                let highest = if self.wal_replaying {
                    // Frames without a number were logged when the default was count plus one.
                    edges.len() as u32
                } else {
                    edges.last().map_or(0, |e| e.compaction_seq)
                };
                highest.checked_add(1).ok_or_else(|| {
                    inv_arg("compaction_seq is exhausted for this trace; pass an unused value")
                })?
            }
        };
        let pre_tokens = match j_strict_opt_u64(val, "pre_tokens")? {
            Some(v) => v,
            None => compacted
                .iter()
                .filter_map(|h| self.compaction_ledger.get_turn(h))
                .map(|t| t.approx_tokens as u64)
                .sum(),
        };
        let summary_tokens = match j_strict_opt_u64(val, "summary_tokens")? {
            Some(v) => v,
            None => pending_summary
                .as_ref()
                .map(|t| t.approx_tokens as u64)
                .or_else(|| {
                    self.compaction_ledger
                        .get_turn(&summary_hash)
                        .map(|t| t.approx_tokens as u64)
                })
                .unwrap_or(0),
        };
        let timestamp_ns = j_strict_opt_i64(val, "timestamp_ns")?.unwrap_or(0);
        let strategy = val
            .get("strategy")
            .and_then(JsonValue::as_str)
            .unwrap_or("sliding_summary")
            .to_string();
        let mut metadata = BTreeMap::new();
        if let Some(mo) = obj.get("metadata").and_then(JsonValue::as_object) {
            for (k, v) in mo {
                if let Some(sv) = v.as_str() {
                    metadata.insert(k.clone(), sv.to_string());
                }
            }
        }
        let rec = EdgeCompactionRecord::new(
            trace_id.to_string(),
            tenant_id.to_string(),
            compaction_seq,
            pre_head,
            compacted,
            summary_hash,
            post_first,
            pre_tokens,
            summary_tokens,
            timestamp_ns,
            strategy,
            metadata,
        );
        // Validate the entire edge BEFORE committing the optional summary turn!
        let (validated_rec, exists) = self
            .compaction_ledger
            .validate_compaction_record(rec, pending_summary.is_some())?;
        let saved = if let Some(turn) = pending_summary {
            // One admission and one WAL record for the logical request. A
            // refused edge cannot leave an orphan summary or advance its head.
            let mut encoded = Vec::new();
            if !exists {
                validated_rec.encode_into(&mut encoded)?;
            }
            let growth = self.compaction_ledger.turn_growth(trace_id, tenant_id, &turn) + encoded.len();
            self.compaction_ledger.check_growth(growth)?;
            self.admit(growth)?;
            let log = self.wal_enabled && !self.wal_replaying;
            if log {
                // Log the resolved number, so that a replay does not derive it again.
                let mut request = obj.clone();
                j_int(&mut request, "compaction_seq", compaction_seq.into());
                self.append_wal_frame_no_checkpoint(
                    WAL_OP_COMPACTION_SUMMARY,
                    JsonValue::Object(request).to_canonical_string().as_bytes(),
                )?;
            }
            self.compaction_ledger.commit_turn(trace_id, tenant_id, turn);
            if !exists {
                self.compaction_ledger.commit_compaction(validated_rec.clone())?;
            }
            if log {
                self.maybe_auto_checkpoint();
            }
            validated_rec
        } else {
            self.record_compaction_edge(validated_rec)?
        };
        let mut out = match saved.to_json() {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        j_str(&mut out, "kind", "edge");
        Ok(JsonValue::Object(out))
    }

    /// Rehydrate a compacted trace in `"exact_llm"`, `"full_lossless"`, or `"at_turn:<n>"` mode.
    #[inline(never)]
    pub fn rehydrate_compaction_json(&self, trace_id: &str, mode: &str) -> Result<String> {
        Ok(self
            .rehydrate_compaction_val(trace_id, mode)?
            .to_canonical_string())
    }

    #[inline(never)]
    pub(crate) fn rehydrate_compaction_val(&self, trace_id: &str, mode: &str) -> Result<JsonValue> {
        let tenant = self.resolve_compaction_tenant(trace_id);
        self.rehydrate_compaction_for_tenant_val(trace_id, tenant, mode)
    }

    /// Rehydrate a compacted trace with an explicit tenant isolation check.
    #[inline(never)]
    pub fn rehydrate_compaction_for_tenant_json(
        &self,
        trace_id: &str,
        tenant_id: &str,
        mode: &str,
    ) -> Result<String> {
        Ok(self
            .rehydrate_compaction_for_tenant_val(trace_id, tenant_id, mode)?
            .to_canonical_string())
    }

    #[inline(never)]
    pub(crate) fn rehydrate_compaction_for_tenant_val(
        &self,
        trace_id: &str,
        tenant_id: &str,
        mode: &str,
    ) -> Result<JsonValue> {
        if trace_id.trim().is_empty() {
            return Err(inv_arg("trace_id must not be empty"));
        }
        if trace_id.len() > 65_536 {
            return Err(too_large("trace_id exceeds maximum length"));
        }
        let parsed_mode = parse_rehydrate_mode(mode)?;
        let traj = self
            .compaction_ledger
            .rehydrate(trace_id, tenant_id, parsed_mode)?;
        Ok(traj.to_json())
    }

    /// Analyze dropped-entity / fact recall forensics across all compaction edges of `trace_id`.
    #[inline(never)]
    pub fn analyze_compaction_json(&self, trace_id: &str) -> Result<String> {
        Ok(self.analyze_compaction_val(trace_id)?.to_canonical_string())
    }

    #[inline(never)]
    pub(crate) fn analyze_compaction_val(&self, trace_id: &str) -> Result<JsonValue> {
        let tenant = self.resolve_compaction_tenant(trace_id);
        self.analyze_compaction_for_tenant_val(trace_id, tenant)
    }

    /// Analyze dropped-entity / fact recall forensics for `(trace_id, tenant_id)`.
    #[inline(never)]
    pub fn analyze_compaction_for_tenant_json(
        &self,
        trace_id: &str,
        tenant_id: &str,
    ) -> Result<String> {
        Ok(self
            .analyze_compaction_for_tenant_val(trace_id, tenant_id)?
            .to_canonical_string())
    }

    #[inline(never)]
    pub(crate) fn analyze_compaction_for_tenant_val(
        &self,
        trace_id: &str,
        tenant_id: &str,
    ) -> Result<JsonValue> {
        if trace_id.trim().is_empty() {
            return Err(inv_arg("trace_id must not be empty"));
        }
        if trace_id.len() > 65_536 {
            return Err(too_large("trace_id exceeds maximum length"));
        }
        let edges = self.compaction_ledger.edges_for_trace(trace_id, tenant_id)?;
        let recall = self
            .compaction_ledger
            .entity_recall_for_trace(trace_id, tenant_id)?;
        let mut total_pre_tokens = 0u64;
        let mut total_summary_tokens = 0u64;
        let mut per_edge = Vec::with_capacity(edges.len());
        for e in &edges {
            total_pre_tokens = total_pre_tokens.saturating_add(e.pre_tokens);
            total_summary_tokens = total_summary_tokens.saturating_add(e.summary_tokens);
            let mut em = BTreeMap::new();
            j_str(&mut em, "edge_id", &hex_encode(&e.edge_id));
            j_int(&mut em, "compaction_seq", e.compaction_seq as i64);
            j_str(&mut em, "strategy", &e.strategy);
            j_int(&mut em, "pre_tokens", e.pre_tokens as i64);
            j_int(&mut em, "summary_tokens", e.summary_tokens as i64);
            if let Ok(er) = self
                .compaction_ledger
                .entity_recall_for_edge(&e.edge_id, tenant_id)
            {
                j_set(&mut em, "entity_recall", er.to_json());
            }
            per_edge.push(JsonValue::Object(em));
        }
        let compression_ratio = if total_summary_tokens > 0 {
            total_pre_tokens as f64 / total_summary_tokens as f64
        } else {
            1.0
        };
        let recall_json = recall.to_json();
        let mut m = BTreeMap::new();
        j_strs(
            &mut m,
            &[
                ("trace_id", trace_id),
                ("tenant_id", tenant_id),
                ("prolly_root_hash", &hex_encode(&self.compaction_prolly_root_hash())),
            ],
        );
        j_ints(
            &mut m,
            &[
                ("compaction_count", edges.len() as i64),
                ("total_pre_tokens", total_pre_tokens as i64),
                ("total_summary_tokens", total_summary_tokens as i64),
                ("total_pre_entities", recall.total_pre_entities as i64),
            ],
        );
        j_f64s(
            &mut m,
            &[
                ("compression_ratio", compression_ratio),
                ("entity_retention_ratio", recall.entity_retention_ratio),
                ("entity_drop_rate", recall.entity_drop_rate),
            ],
        );
        if let Some(p) = recall_json.get("preserved_entities") {
            j_set(&mut m, "preserved_entities", p.clone());
        }
        if let Some(d) = recall_json.get("dropped_entities") {
            j_set(&mut m, "dropped_entities", d.clone());
        }
        j_set(&mut m, "entity_recall", recall_json);
        j_set(&mut m, "per_edge", JsonValue::Array(per_edge));
        Ok(JsonValue::Object(m))
    }

    /// Return deterministic Prolly-Tree `(key, hash)` entries (`cturn:`, `cedge:`, `ctrace:`,
    /// `cowner:`) for compaction sync.
    pub fn compaction_prolly_entries(&self) -> Vec<(String, [u8; 32])> {
        self.compaction_ledger.prolly_entries()
    }

    /// Return the history-independent BLAKE3 Prolly-Tree root digest of the embedded compaction
    /// ledger (guaranteed identical to `compaction_prolly_summary().root_hash`).
    pub fn compaction_prolly_root_hash(&self) -> [u8; 32] {
        ProllySyncTree::from_entries(self.compaction_ledger.prolly_entries()).root_hash()
    }

    /// Build a compact `< 1 KiB` Prolly-Tree root summary over the compaction ledger namespaces.
    pub fn compaction_prolly_summary(&self) -> ProllySyncSummary {
        ProllySyncTree::from_entries(self.compaction_ledger.prolly_entries()).summary()
    }

    /// Export a CRC32C-verified `TECL` compaction sync delta for peer-to-peer / cloud sync.
    pub fn export_compaction_sync_delta(&self) -> Result<Vec<u8>> {
        self.compaction_ledger.encode_binary()
    }

    /// Verify and idempotently merge a `TECL` compaction sync delta into this database,
    /// persisting newly merged records via micro-WAL (`TEDW`/`TEWE`) when WAL is enabled.
    pub fn apply_compaction_sync_delta(&mut self, delta_bytes: &[u8]) -> Result<usize> {
        let incoming = EdgeCompactionLedger::decode_binary(delta_bytes)?;
        // The merge validates cross-record dependencies as it goes. Keep the partial
        // ledger private until both the merge and the durable append have succeeded.
        let mut pending = self.compaction_ledger.clone();
        let merged = pending.merge_pending(&incoming)?;
        self.admit(pending.encoded_bytes().saturating_sub(self.compaction_ledger.encoded_bytes()))?;
        // A new owner of a known turn changes the root without counting as merged. Log that delta
        // too, or replay would lose the owner. The roots are compared only when that decides.
        let log = self.wal_enabled
            && !self.wal_replaying
            && (merged > 0
                || pending.prolly_root_hash() != self.compaction_ledger.prolly_root_hash());
        if log {
            self.append_wal_frame_no_checkpoint(WAL_OP_COMPACTION_DELTA, delta_bytes)?;
        }
        self.compaction_ledger = pending;
        if log {
            self.maybe_auto_checkpoint();
        }
        Ok(merged)
    }

    // ── 14. Shadow-Mode Flight-Data-Recorder & Priority LTE Upload Queue ─────────────────────────

    /// Borrow the embedded [`EdgeFlightRecorder`].
    pub fn flight_recorder(&self) -> &EdgeFlightRecorder {
        &self.flight_recorder
    }

    /// Direct recorder mutations bypass per-operation WAL appends. Call
    /// `sync_wal` (native) or `checkpoint` to persist such changes.
    pub fn flight_recorder_mut(&mut self) -> &mut EdgeFlightRecorder {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.recorder_dirty = true;
        }
        &mut self.flight_recorder
    }

    // A drain changes only the transient lease. Recovery always starts queued.
    pub(crate) fn flight_upload_mut(&mut self) -> &mut EdgeFlightRecorder {
        &mut self.flight_recorder
    }

    /// Reconfigure ring-buffer memory and duration limits on the embedded flight recorder
    /// in-place while preserving active ring frames, armed clips, upload queue, encryption key,
    /// policy high-water marks, and deployed trigger policy.
    #[inline(never)]
    pub fn configure_flight_recorder(
        &mut self,
        max_ring_bytes: usize,
        max_ring_duration_ms: i64,
    ) -> Result<()> {
        let mut cfg = self.flight_recorder.config().clone();
        cfg.max_ring_bytes = max_ring_bytes;
        cfg.max_ring_duration_ms = max_ring_duration_ms;
        self.configure_flight_recorder_config(cfg)
    }

    /// Update the embedded flight recorder configuration in-place (automatically inheriting the DB's
    /// active XChaCha20-Poly1305 encryption key when `config.encryption_key` is `None`),
    /// preserving ring frames, pending clips, upload queue, acked IDs, and anti-rollback state.
    #[inline(never)]
    pub fn configure_flight_recorder_config(
        &mut self,
        mut config: FlightRecorderConfig,
    ) -> Result<()> {
        if config.encryption_key.is_none()
            && let Some(ref db_key) = self.encryption_key
        {
            config.encryption_key = Some(FlightEncryptionKey::from_bytes(*db_key.0));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut next = self.flight_recorder.clone();
            next.update_config(config)?;
            self.commit_recorder(next, WAL_OP_FLIGHT_POLICY)
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.flight_recorder.update_config(config)
        }
    }

    // A successful seal, deployment or policy change must be recoverable
    // before it is observable. Keep the old pending window on WAL failure.
    #[cfg(not(target_arch = "wasm32"))]
    fn commit_recorder(&mut self, next: EdgeFlightRecorder, op: u8) -> Result<()> {
        let durable_change = op == WAL_OP_FLIGHT_POLICY
            || next.stats().clips_frozen != self.flight_recorder.stats().clips_frozen;
        let log = self.wal_enabled && !self.wal_replaying && durable_change;
        if log {
            let size = next.durable_bytes()?;
            if self.ordinary_bytes() + size > MAX_EDGE_SNAPSHOT_BYTES as u64 {
                return Err(too_large("edge store full: recorder snapshot budget exceeded"));
            }
            let prior = (!self.recorder_dirty).then_some(&self.flight_recorder);
            let mut state = next.encode_state(prior, self.is_encrypted())?;
            let result = self.append_wal_frame_no_checkpoint(op, &state);
            if self.is_encrypted() {
                xchacha20::zeroize_bytes(&mut state);
            }
            result?;
            self.capacity.recorder_bytes = size;
            self.recorder_dirty = false;
        } else if durable_change && !self.wal_replaying {
            // Logging can be disabled while a policy changes or a clip is sealed.
            // The next recorder write or sync must carry the complete queue.
            self.recorder_dirty = true;
        }
        self.flight_recorder = next;
        if log {
            self.maybe_auto_checkpoint();
        }
        Ok(())
    }

    /// Configure mandatory OTA fleet policy authentication (`PolicyAuthMode::HybridPqPublicKey`
    /// or `PolicyAuthMode::HmacSharedSecret`) for [`Self::deploy_flight_trigger_policy_json`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_flight_policy_auth(&mut self, auth: Option<PolicyAuthMode>) -> Result<()> {
        let Some(auth) = auth else {
            return if self.flight_policy_auth().is_some() {
                Err(perm_denied("cannot clear pinned flight policy authentication"))
            } else {
                Ok(())
            };
        };
        let mut next = self.flight_recorder.clone();
        next.pin_policy_auth(auth)?;
        self.commit_recorder(next, WAL_OP_FLIGHT_POLICY)
    }

    /// Pin a symmetric HMAC-SHA256 shared key (minimum 16 bytes) for verifying OTA trigger policies.
    /// An in-memory pin requires encryption before saving, checkpointing or logging recorder state.
    /// Clearing the database key leaves the pin active and prevents plaintext persistence.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_flight_policy_hmac_secret(&mut self, secret: Vec<u8>) -> Result<()> {
        if secret.len() < MIN_FLEET_SIGNING_KEY_BYTES {
            return Err(inv_arg("fleet policy HMAC secret must be at least 16 bytes"));
        }
        self.set_flight_policy_auth(Some(PolicyAuthMode::HmacSharedSecret(secret)))
    }

    /// Pin an asymmetric Hybrid Post-Quantum (`ML-DSA-65 + Ed25519`) public verifying key for
    /// verifying OTA trigger policies without any shared secret on the edge device.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_flight_policy_hybrid_pq_verifying_key(&mut self, vk: HybridPqVerifyingKey) -> Result<()> {
        self.set_flight_policy_auth(Some(PolicyAuthMode::HybridPqPublicKey(vk)))
    }

    /// Return the currently configured OTA fleet policy authentication mode, if any.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn flight_policy_auth(&self) -> Option<&PolicyAuthMode> {
        self.flight_recorder.pinned_policy_auth()
    }

    /// Hot-deploy a versioned, BLAKE3-verified fleet trigger policy from JSON.
    #[inline(never)]
    pub fn deploy_flight_trigger_policy_json(&mut self, policy_json: &str) -> Result<String> {
        let val = json::parse(policy_json)?;
        Ok(self
            .deploy_flight_trigger_policy_val(&val)?
            .to_canonical_string())
    }

    #[inline(never)]
    pub(crate) fn deploy_flight_trigger_policy_val(&mut self, val: &JsonValue) -> Result<JsonValue> {
        let obj = val
            .as_object()
            .ok_or_else(|| inv_arg("flight policy must be a JSON object"))?;
        let policy_id = j_req_s(val, "policy_id")?;
        let version = j_strict_opt_u64(val, "version")?
            .ok_or_else(|| inv_arg("missing integer 'version'"))?;
        let rules_arr = obj
            .get("rules")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| inv_arg("missing array 'rules'"))?;
        if rules_arr.len() > MAX_POLICY_RULES {
            return Err(inv_arg("too many trigger policy rules"));
        }
        let mut rules = Vec::with_capacity(rules_arr.len());
        for item in rules_arr {
            rules.push(parse_trigger_rule_json(item)?);
        }
        let fleet_id_opt = j_strict_opt_str(val, "fleet_id")?;
        let mut policy = match fleet_id_opt {
            Some(fid) if !fid.is_empty() => {
                TriggerPolicy::new_for_fleet(policy_id, fid, version, rules)?
            }
            _ => TriggerPolicy::new(policy_id, version, rules)?,
        };
        if let Some(hash_hex) = j_strict_opt_str(val, "policy_hash")?.filter(|s| !s.is_empty()) {
            policy.policy_hash = parse_hash32(hash_hex)?;
        }
        let fleet_sig_val = obj
            .get("fleet_signature")
            .filter(|v| !matches!(v, JsonValue::Null));
        let signer_kid_val = obj
            .get("signer_key_id")
            .filter(|v| !matches!(v, JsonValue::Null));
        let hybrid_pq_val = obj
            .get("hybrid_pq_signature")
            .filter(|v| !matches!(v, JsonValue::Null));

        // Validate policy integrity, signature authentication, fleet binding, AND anti-rollback
        // BEFORE applying any config overrides so a rejected policy NEVER mutates config or state!
        policy.verify_integrity()?;
        #[cfg(not(target_arch = "wasm32"))]
        let policy_auth_configured = self.flight_policy_auth().is_some();
        #[cfg(target_arch = "wasm32")]
        let policy_auth_configured = false;

        #[cfg(not(target_arch = "wasm32"))]
        if let Some(auth) = self.flight_policy_auth() {
            if let Some(fid) = fleet_id_opt
                && !fid.is_empty()
                && fid != self.flight_recorder.config().fleet_id
            {
                return Err(perm_denied(
                    "policy JSON cannot overwrite flight recorder fleet_id when policy authentication is configured",
                ));
            }
            if let Some(sig_val) = fleet_sig_val {
                let sig_hex = sig_val
                    .as_str()
                    .ok_or_else(|| inv_arg("'fleet_signature' must be a 64-character hex string"))?;
                policy.fleet_signature = Some(parse_hash32(sig_hex)?);
            }
            if let Some(kid_val) = signer_kid_val {
                let kid = kid_val
                    .as_str()
                    .ok_or_else(|| inv_arg("'signer_key_id' must be a string"))?;
                if kid.is_empty() || kid.len() > MAX_IDENTIFIER_BYTES {
                    return Err(inv_arg("invalid 'signer_key_id' length"));
                }
                policy.signer_key_id = Some(kid.to_string());
            }
            match auth {
                PolicyAuthMode::HmacSharedSecret(secret) => {
                    policy.verify_signature(secret)?;
                }
                PolicyAuthMode::HybridPqPublicKey(vk) => {
                    if let Some(pq_val) = hybrid_pq_val {
                        let sig = match pq_val {
                            JsonValue::Object(_) => HybridPqSignature::from_json_value(pq_val)?,
                            JsonValue::String(s) => {
                                let bytes =
                                    hex_decode(s.trim()).or_else(|_| base64_decode(s.trim()))?;
                                HybridPqSignature::from_bytes(&bytes)?
                            }
                            _ => {
                                return Err(inv_arg(
                                    "'hybrid_pq_signature' must be a JSON object, hex string, or base64 string",
                                ));
                            }
                        };
                        policy.hybrid_pq_signature = Some(sig);
                    }
                    policy.verify_hybrid_pq_signature(vk)?;
                }
            }
        } else if fleet_sig_val.is_some()
            || hybrid_pq_val.is_some()
            || signer_kid_val.is_some()
        {
            return Err(perm_denied(
                "signed TriggerPolicy cannot be verified: no policy authentication key is configured on recorder",
            ));
        }

        #[cfg(target_arch = "wasm32")]
        if fleet_sig_val.is_some() || hybrid_pq_val.is_some() || signer_kid_val.is_some() {
            return Err(perm_denied(
                "signed TriggerPolicy cannot be verified: no policy authentication key is configured on recorder",
            ));
        }

        self.flight_recorder.check_policy_anti_rollback(&policy)?;

        // Parse & validate optional config overrides upfront before mutating anything.
        let mut cfg = self.flight_recorder.config().clone();
        let mut cfg_changed = false;
        if !policy_auth_configured && let Some(fid) = fleet_id_opt {
            cfg.fleet_id = fid.to_string();
            cfg_changed = true;
        }
        if let Some(vid) = j_strict_opt_str(val, "vehicle_or_node_id")? {
            cfg.vehicle_or_node_id = vid.to_string();
            cfg_changed = true;
        }
        if let Some(v) = j_strict_opt_usize(val, "max_ring_bytes")? {
            cfg.max_ring_bytes = v;
            cfg_changed = true;
        }
        if let Some(v) = j_strict_opt_i64(val, "max_ring_duration_ms")? {
            cfg.max_ring_duration_ms = v;
            cfg_changed = true;
        }
        if let Some(v) = j_strict_opt_usize(val, "max_frozen_clips")? {
            cfg.max_frozen_clips = v;
            cfg_changed = true;
        }
        if let Some(v) = j_strict_opt_usize(val, "max_upload_queue_bytes")? {
            cfg.max_upload_queue_bytes = v;
            cfg_changed = true;
        }
        if let Some(v) = j_strict_opt_bool(val, "compress_clips")? {
            cfg.compress_clips = v;
            cfg_changed = true;
        }
        #[cfg(not(target_arch = "wasm32"))]
        let summary = {
            let mut next = self.flight_recorder.clone();
            if cfg_changed {
                next.update_config(cfg)?;
            }
            let summary = match self.flight_policy_auth() {
                Some(auth) => next.deploy_authenticated_trigger_policy(policy, auth)?,
                None => next.deploy_trigger_policy(policy)?,
            };
            self.commit_recorder(next, WAL_OP_FLIGHT_POLICY)?;
            summary
        };
        #[cfg(target_arch = "wasm32")]
        let summary = {
            if cfg_changed {
                self.flight_recorder.update_config(cfg)?;
            }
            self.flight_recorder.deploy_trigger_policy(policy)?
        };
        Ok(policy_summary_to_json(&summary))
    }

    /// Ingest a multimodal telemetry frame from JSON into the flight recorder ring buffer,
    /// evaluate all active trigger rules inline, and return triggered events + ring telemetry JSON.
    #[inline(never)]
    pub fn flight_ingest_frame_json(&mut self, frame_json: &str) -> Result<String> {
        let val = json::parse(frame_json)?;
        Ok(self.flight_ingest_frame_val(&val)?.to_canonical_string())
    }

    #[inline(never)]
    pub(crate) fn flight_ingest_frame_val(&mut self, val: &JsonValue) -> Result<JsonValue> {
        let obj = val
            .as_object()
            .ok_or_else(|| inv_arg("flight frame must be a JSON object"))?;
        let timestamp_ms = j_strict_opt_i64(val, "timestamp_ms")?
            .ok_or_else(|| inv_arg("missing integer 'timestamp_ms'"))?;
        let modality_str = j_strict_opt_str(val, "modality")?.unwrap_or("can_bus");
        let camera_id = j_strict_opt_u8(val, "camera_id")?.unwrap_or(0);
        let modality = parse_frame_modality(modality_str, camera_id)?;
        let payload = if let Some(b64) = j_strict_opt_str(val, "payload_b64")? {
            let max_b64 = MAX_CLIP_BUNDLE_BYTES
                .div_ceil(3)
                .saturating_mul(4)
                .saturating_add(MAX_CLIP_BUNDLE_BYTES / 4)
                .saturating_add(64);
            if b64.len() > max_b64 {
                return Err(too_large("frame payload_b64 exceeds limit"));
            }
            base64_decode_bounded(b64, MAX_CLIP_BUNDLE_BYTES)?
        } else if let Some(txt) = j_strict_opt_str(val, "payload_text")? {
            if txt.len() > MAX_CLIP_BUNDLE_BYTES {
                return Err(too_large("frame payload exceeds limit"));
            }
            txt.as_bytes().to_vec()
        } else {
            Vec::new()
        };
        let mut metrics = BTreeMap::new();
        if let Some(mv) = obj.get("metrics")
            && !matches!(mv, JsonValue::Null)
        {
            let mo = mv
                .as_object()
                .ok_or_else(|| inv_arg("metrics must be a JSON object"))?;
            if mo.len() > MAX_FRAME_METRICS {
                return Err(too_large("frame metrics count exceeds cap"));
            }
            for (k, v) in mo {
                if k.len() > MAX_IDENTIFIER_BYTES {
                    return Err(inv_arg("metric key exceeds maximum length"));
                }
                let num = match v {
                    JsonValue::Float(f) => *f,
                    JsonValue::Int(i) => *i as f64,
                    _ => return Err(inv_arg("metric must be numeric")),
                };
                if !num.is_finite() {
                    return Err(inv_arg("metric must be finite"));
                }
                metrics.insert(k.clone(), num);
            }
        }
        let frame = RecorderFrame::new(timestamp_ms, modality, payload).with_metrics(metrics);
        #[cfg(not(target_arch = "wasm32"))]
        let events = if self.wal_enabled && self.flight_recorder.may_seal(&frame) {
            let mut next = self.flight_recorder.clone();
            let events = next.ingest_frame(frame)?;
            self.commit_recorder(next, WAL_OP_FLIGHT_ENQUEUE)?;
            events
        } else {
            let before = self.flight_recorder.stats().clips_frozen;
            let events = self.flight_recorder.ingest_frame(frame)?;
            if self.flight_recorder.stats().clips_frozen != before {
                self.recorder_dirty = true;
            }
            events
        };
        #[cfg(target_arch = "wasm32")]
        let events = self.flight_recorder.ingest_frame(frame)?;

        let mut m = BTreeMap::new();
        j_bool(&mut m, "triggered", !events.is_empty());
        j_set(
            &mut m,
            "events",
            JsonValue::Array(events.iter().map(trigger_event_to_json).collect()),
        );
        j_ints(
            &mut m,
            &[
                ("triggered_count", events.len() as i64),
                ("ring_frames", self.flight_recorder.ring_len() as i64),
                ("ring_bytes", self.flight_recorder.ring_bytes() as i64),
                ("pending_clips", self.flight_recorder.pending_clip_count() as i64),
                ("upload_queue_clips", self.flight_recorder.upload_queue().len() as i64),
            ],
        );
        Ok(JsonValue::Object(m))
    }

    /// Close elapsed windows on a quiet sensor stream without cutting active windows short.
    pub fn flight_close_completed_clips(&mut self, now_ms: i64) -> Result<usize> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if !self.flight_recorder.has_elapsed_clip(now_ms) {
                return Ok(0);
            }
            let mut next = self.flight_recorder.clone();
            let count = next.close_completed_clips(now_ms);
            self.commit_recorder(next, WAL_OP_FLIGHT_ENQUEUE)?;
            Ok(count)
        }
        #[cfg(target_arch = "wasm32")]
        {
            Ok(self.flight_recorder.close_completed_clips(now_ms))
        }
    }

    /// Immediately seal and enqueue all armed post-trigger clips (returns count flushed).
    pub fn flight_flush_clips(&mut self) -> Result<usize> {
        if self.flight_recorder.pending_clip_count() == 0 {
            return Ok(0);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut next = self.flight_recorder.clone();
            let count = next.flush_pending_clips()?.len();
            self.commit_recorder(next, WAL_OP_FLIGHT_ENQUEUE)?;
            Ok(count)
        }
        #[cfg(target_arch = "wasm32")]
        {
            Ok(self.flight_recorder.flush_pending_clips()?.len())
        }
    }

    /// Drain a byte-budgeted priority batch of sealed `TDFR` v1 clip bundles (base64 + metadata).
    #[inline(never)]
    pub fn flight_drain_upload_batch_json(&mut self, max_bytes: usize) -> Result<String> {
        Ok(self
            .flight_drain_upload_batch_val(max_bytes)
            .to_canonical_string())
    }

    #[inline(never)]
    pub(crate) fn flight_drain_upload_batch_val(&mut self, max_bytes: usize) -> JsonValue {
        let clips = self.flight_recorder.drain_upload_batch(max_bytes);
        frozen_clips_batch_to_json(&clips)
    }

    /// Idempotently acknowledge durable cloud upload of `clip_id_hex` (64-char BLAKE3 hex).
    #[inline(never)]
    pub fn flight_ack_clip(&mut self, clip_id_hex: &str) -> Result<bool> {
        let clip_id = parse_hash32(clip_id_hex)?;
        if self.flight_recorder.upload_queue().is_acked(&clip_id) {
            return Ok(false);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if self.recorder_dirty || !self.wal_enabled {
                let mut next = self.flight_recorder.clone();
                let acked = next.ack_uploaded(clip_id);
                self.commit_recorder(next, WAL_OP_FLIGHT_POLICY)?;
                return Ok(acked);
            }
            let size = self.flight_recorder.durable_bytes_after_ack(&clip_id)?;
            if self.ordinary_bytes() + size > MAX_EDGE_SNAPSHOT_BYTES as u64
                && size > self.capacity.recorder_bytes
            {
                return Err(too_large("edge store full: recorder ACK budget exceeded"));
            }
            self.append_wal_frame_no_checkpoint(WAL_OP_FLIGHT_ACK, &clip_id)?;
            let acked = self.flight_recorder.ack_uploaded(clip_id);
            self.capacity.recorder_bytes = size;
            self.maybe_auto_checkpoint();
            Ok(acked)
        }
        #[cfg(target_arch = "wasm32")]
        {
            Ok(self.flight_recorder.ack_uploaded(clip_id))
        }
    }

    /// Return a drained in-flight clip back into the priority upload queue after a transient
    /// network failure (LTE retry). Returns `true` if the clip was re-enqueued.
    #[inline(never)]
    pub fn flight_nack_clip(&mut self, clip_id_hex: &str) -> Result<bool> {
        let clip_id = parse_hash32(clip_id_hex)?;
        if !self.flight_recorder.upload_queue().is_in_flight(&clip_id) {
            return Ok(false);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if self.recorder_dirty {
                let mut next = self.flight_recorder.clone();
                let reclaimed = matches!(
                    next.reclaim_in_flight(clip_id),
                    Some(EnqueueStatus::Enqueued { .. })
                );
                self.commit_recorder(next, WAL_OP_FLIGHT_POLICY)?;
                return Ok(reclaimed);
            }
            self.append_wal_frame_no_checkpoint(WAL_OP_FLIGHT_NACK, &clip_id)?;
            let reclaimed = matches!(
                self.flight_recorder.reclaim_in_flight(clip_id),
                Some(EnqueueStatus::Enqueued { .. })
            );
            self.maybe_auto_checkpoint();
            Ok(reclaimed)
        }
        #[cfg(target_arch = "wasm32")]
        {
            Ok(matches!(
                self.flight_recorder.reclaim_in_flight(clip_id),
                Some(EnqueueStatus::Enqueued { .. })
            ))
        }
    }

    /// Return comprehensive JSON telemetry for the embedded flight recorder & upload queue.
    #[inline(never)]
    pub fn flight_recorder_stats_json(&self) -> String {
        self.flight_recorder_stats_val().to_canonical_string()
    }

    #[inline(never)]
    pub(crate) fn flight_recorder_stats_val(&self) -> JsonValue {
        let st = self.flight_recorder.stats();
        let cfg = self.flight_recorder.config();
        let mut m = BTreeMap::new();
        j_strs(
            &mut m,
            &[
                ("fleet_id", &cfg.fleet_id),
                ("vehicle_or_node_id", &cfg.vehicle_or_node_id),
            ],
        );
        j_bool(&mut m, "encrypted", cfg.encryption_key.is_some());
        j_bool(&mut m, "compress_clips", cfg.compress_clips);
        let ids = self.flight_recorder.upload_queue().in_flight_clip_ids();
        j_set(&mut m, "in_flight_clip_ids", j_str_arr(&ids));
        if let Some(p) = self.flight_recorder.active_policy() {
            j_str(&mut m, "active_policy_id", &p.policy_id);
            j_int(&mut m, "active_policy_version", p.version as i64);
        }
        j_ints(
            &mut m,
            &[
                ("max_ring_bytes", cfg.max_ring_bytes as i64),
                ("max_ring_duration_ms", cfg.max_ring_duration_ms),
                ("frames_ingested", st.frames_ingested as i64),
                ("bytes_ingested", st.bytes_ingested as i64),
                ("frames_evicted_bytes", st.frames_evicted_bytes as i64),
                ("frames_evicted_duration", st.frames_evicted_duration as i64),
                ("frames_dropped_oversized", st.frames_dropped_oversized as i64),
                ("ring_frames_current", st.ring_frames_current as i64),
                ("ring_bytes_current", st.ring_bytes_current as i64),
                ("ring_peak_bytes", st.ring_peak_bytes as i64),
                ("triggers_fired", st.triggers_fired as i64),
                ("triggers_merged", st.triggers_merged as i64),
                (
                    "triggers_suppressed_cooldown",
                    st.triggers_suppressed_cooldown as i64,
                ),
                (
                    "triggers_suppressed_rate_limit",
                    st.triggers_suppressed_rate_limit as i64,
                ),
                ("clips_frozen", st.clips_frozen as i64),
                ("clips_encrypted", st.clips_encrypted as i64),
                ("seal_errors", st.seal_errors as i64),
                ("frozen_raw_bytes_total", st.frozen_raw_bytes_total as i64),
                (
                    "frozen_sealed_bytes_total",
                    st.frozen_sealed_bytes_total as i64,
                ),
                ("pending_clips_current", st.pending_clips_current as i64),
                ("upload_queue_clips", st.upload_queue_clips as i64),
                ("upload_queue_bytes", st.upload_queue_bytes as i64),
                (
                    "clips_evicted_low_priority",
                    st.clips_evicted_low_priority as i64,
                ),
                (
                    "clips_dropped_low_priority",
                    st.clips_dropped_low_priority as i64,
                ),
                ("clips_dropped_duplicate", st.clips_dropped_duplicate as i64),
                ("clips_acked", st.clips_acked as i64),
            ],
        );
        JsonValue::Object(m)
    }
}

#[inline(never)]
pub(crate) fn inv_arg(msg: &str) -> DbError {
    DbError::InvalidArgument(msg.to_string())
}

#[inline(never)]
pub(crate) fn not_found(msg: &str) -> DbError {
    DbError::NotFound(msg.to_string())
}

#[inline(never)]
pub(crate) fn qparse(msg: &str) -> DbError {
    DbError::QueryParse(msg.to_string())
}

#[inline(never)]
pub(crate) fn perm_denied(msg: &str) -> DbError {
    DbError::PermissionDenied(msg.to_string())
}

#[inline(never)]
pub(crate) fn lock_poisoned() -> DbError {
    DbError::LockPoisoned("edge handle mutex poisoned".to_string())
}

#[inline(never)]
pub(crate) fn concat2(a: &str, b: &str) -> String {
    let mut s = String::with_capacity(a.len() + b.len());
    s.push_str(a);
    s.push_str(b);
    s
}

#[inline(never)]
fn random_edge_id(prefix: &str) -> Result<String> {
    // Native OS entropy or the Web Crypto seeded pool. WAL entries carry the
    // resolved IDs, so crash replay has no dependency on generating them again.
    let bytes = xchacha20::generate_nonce_24_with_context(None, prefix.as_bytes(), 0)?;
    Ok(concat2(prefix, &hex_encode(&bytes[..16])))
}

pub(crate) fn prefixed_u64(prefix: &str, n: u64) -> String {
    let mut s = String::with_capacity(prefix.len() + 20);
    s.push_str(prefix);
    let mut buf = [0u8; 20];
    let mut i = 20usize;
    let mut v = n;
    if v == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while v > 0 {
            i -= 1;
            buf[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    // SAFETY: `buf[i..]` contains only ASCII digits `b'0'..=b'9'`.
    s.push_str(unsafe { std::str::from_utf8_unchecked(&buf[i..]) });
    s
}

#[inline(never)]
fn j_opt_hash32(val: &JsonValue, k: &str) -> Result<Option<[u8; 32]>> {
    match val.get(k) {
        Some(JsonValue::String(s)) if !s.is_empty() => Ok(Some(parse_hash32(s)?)),
        _ => Ok(None),
    }
}

#[inline(never)]
fn j_req_f64(val: &JsonValue, k: &str) -> Result<f64> {
    match val.get(k) {
        Some(JsonValue::Float(f)) if f.is_finite() => Ok(*f),
        Some(JsonValue::Int(i)) => Ok(*i as f64),
        _ => Err(inv_arg(k)),
    }
}

#[inline(never)]
fn j_strict_opt_f64(val: &JsonValue, k: &str) -> Result<Option<f64>> {
    match val.get(k) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Float(f)) if f.is_finite() => Ok(Some(*f)),
        Some(JsonValue::Int(i)) => Ok(Some(*i as f64)),
        _ => Err(inv_arg("invalid finite number field")),
    }
}

#[inline(never)]
fn j_strict_opt_u64_max(val: &JsonValue, k: &str, max: u64) -> Result<Option<u64>> {
    match val.get(k) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Int(i)) if *i >= 0 && (*i as u64) <= max => Ok(Some(*i as u64)),
        _ => Err(inv_arg("invalid integer field")),
    }
}

#[inline]
pub(crate) fn j_strict_opt_u64(val: &JsonValue, k: &str) -> Result<Option<u64>> {
    j_strict_opt_u64_max(val, k, u64::MAX)
}

#[inline(never)]
pub(crate) fn j_strict_opt_i64(val: &JsonValue, k: &str) -> Result<Option<i64>> {
    match val.get(k) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Int(i)) => Ok(Some(*i)),
        _ => Err(inv_arg("invalid integer field")),
    }
}

#[inline]
pub(crate) fn j_strict_opt_usize(val: &JsonValue, k: &str) -> Result<Option<usize>> {
    Ok(j_strict_opt_u64_max(val, k, usize::MAX as u64)?.map(|v| v as usize))
}

#[inline]
fn j_strict_opt_u32(val: &JsonValue, k: &str) -> Result<Option<u32>> {
    Ok(j_strict_opt_u64_max(val, k, u32::MAX as u64)?.map(|v| v as u32))
}

#[inline]
fn j_strict_opt_u8(val: &JsonValue, k: &str) -> Result<Option<u8>> {
    Ok(j_strict_opt_u64_max(val, k, u8::MAX as u64)?.map(|v| v as u8))
}

#[inline(never)]
fn j_strict_opt_bool(val: &JsonValue, k: &str) -> Result<Option<bool>> {
    match val.get(k) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Bool(b)) => Ok(Some(*b)),
        _ => Err(inv_arg("invalid boolean field")),
    }
}

#[inline(never)]
fn j_strict_opt_str<'a>(val: &'a JsonValue, k: &str) -> Result<Option<&'a str>> {
    match val.get(k) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.as_str())),
        _ => Err(inv_arg("invalid string field")),
    }
}

/// Refuse a trajectory step that uses pattern syntax of the server.
#[inline(never)]
fn refuse_server_operator(step: &str) -> Result<()> {
    let b = step.as_bytes();
    let is_open = |c: &u8| matches!(c, b'(' | b'{');
    let found = if b.windows(2).any(|w| w == b">>") {
        ">>"
    } else if let Some(at) = b.iter().position(|c| is_open(c) || *c == b':')
        && is_open(&b[at])
    {
        &step[at..=at]
    } else if ends_with_repeat_count(b) {
        "{"
    } else {
        return Ok(());
    };
    Err(qparse(&concat2(
        &concat2("operator '", found),
        "' is not supported in an edge trajectory; use steps such as llm -> tool:bash, and write \
         a name with ( or { as name:... or tool:...",
    )))
}

/// `{3}`, `{>=3}` or `{==3}` at the end, with optional spaces inside.
fn ends_with_repeat_count(step: &[u8]) -> bool {
    let Some(rest) = step.strip_suffix(b"}") else {
        return false;
    };
    let Some(open) = rest.iter().rposition(|c| *c == b'{') else {
        return false;
    };
    let count = rest[open + 1..].trim_ascii();
    let count = count.strip_prefix(b"==").or(count.strip_prefix(b">=")).unwrap_or(count);
    let digits = count.trim_ascii();
    !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)
}

#[inline(never)]
fn parse_rehydrate_mode(mode: &str) -> Result<EdgeRehydrateMode> {
    let trimmed = mode.trim();
    match trimmed {
        "exact_llm" | "exact_llm_view" | "exact" => Ok(EdgeRehydrateMode::ExactLlmView),
        "full_lossless" | "lossless" | "full" => Ok(EdgeRehydrateMode::FullLossless),
        _ => {
            if let Some(rest) = trimmed.strip_prefix("at_turn:") {
                let n = rest
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| inv_arg("invalid at_turn index"))?;
                Ok(EdgeRehydrateMode::AtTurn(n))
            } else {
                Err(inv_arg("unsupported rehydration mode"))
            }
        }
    }
}

#[inline(never)]
fn parse_frame_modality(s: &str, camera_id: u8) -> Result<FrameModality> {
    let lower = s.trim().to_ascii_lowercase();
    // Before the prefixes: "cam" would leave "era" as the index.
    if lower == "camera" {
        return Ok(FrameModality::Camera(camera_id));
    }
    if let Some(rest) = lower
        .strip_prefix("camera:")
        .or_else(|| lower.strip_prefix("camera_"))
        .or_else(|| lower.strip_prefix("cam"))
    {
        let idx = rest
            .parse::<u8>()
            .map_err(|_| inv_arg("invalid camera modality index"))?;
        return Ok(FrameModality::Camera(idx));
    }
    match lower.as_str() {
        "lidar" => Ok(FrameModality::Lidar),
        "can_bus" | "canbus" | "can" => Ok(FrameModality::CanBus),
        "imu" => Ok(FrameModality::Imu),
        "audio" => Ok(FrameModality::Audio),
        "planner_action" | "planner" => Ok(FrameModality::PlannerAction),
        "shadow_policy_output" | "shadow_policy" | "shadow" => {
            Ok(FrameModality::ShadowPolicyOutput)
        }
        "voice_turn" | "voice" => Ok(FrameModality::VoiceTurn),
        _ => Err(inv_arg("unsupported frame modality")),
    }
}

#[inline(never)]
fn parse_trigger_rule_json(val: &JsonValue) -> Result<TriggerRule> {
    let rule_id = j_req_s(val, "rule_id")?;
    let cond_val = val
        .get("condition")
        .ok_or_else(|| inv_arg("trigger rule missing 'condition'"))?;
    let condition = parse_trigger_condition_json(cond_val, 1)?;
    let priority = j_strict_opt_u8(val, "priority")?.unwrap_or(2);
    Ok(TriggerRule {
        rule_id,
        condition,
        priority,
        pre_trigger_ms: j_strict_opt_i64(val, "pre_trigger_ms")?.unwrap_or(5_000),
        post_trigger_ms: j_strict_opt_i64(val, "post_trigger_ms")?.unwrap_or(2_000),
        cooldown_ms: j_strict_opt_i64(val, "cooldown_ms")?.unwrap_or(1_000),
        max_clips_per_hour: j_strict_opt_u32(val, "max_clips_per_hour")?.unwrap_or(60),
    })
}

#[inline(never)]
fn norm_key_buf(s: &str, buf: &mut [u8; 32]) -> usize {
    let mut n = 0usize;
    for b in s.bytes() {
        if b == b'_' || b == b'-' || b == b' ' {
            continue;
        }
        if n >= buf.len() {
            return 0;
        }
        buf[n] = b.to_ascii_lowercase();
        n += 1;
    }
    n
}

#[inline(never)]
fn lookup_norm_key(raw: &str, table: &[(&[u8], u8)]) -> Option<u8> {
    let mut buf = [0u8; 32];
    let n = norm_key_buf(raw, &mut buf);
    let key = &buf[..n];
    for &(pat, id) in table {
        if key == pat {
            return Some(id);
        }
    }
    None
}

#[inline(never)]
fn parse_trigger_condition_json(val: &JsonValue, depth: usize) -> Result<TriggerCondition> {
    if depth > MAX_TRIGGER_CONDITION_DEPTH {
        return Err(inv_arg("trigger condition nesting depth exceeds limit"));
    }
    let kind_raw = j_str_opt(val, "type")
        .or_else(|| j_str_opt(val, "kind"))
        .ok_or_else(|| inv_arg("trigger condition missing 'type'"))?;
    const COND_KEYS: &[(&[u8], u8)] = &[
        (b"humansteeringoverride", 1),
        (b"humanbrakeoverride", 2),
        (b"shadowpolicydivergence", 3),
        (b"timetocollisionbelow", 4),
        (b"ttcbelow", 4),
        (b"voicebargeinburst", 5),
        (b"metricthreshold", 6),
        (b"and", 7),
        (b"compoundand", 7),
        (b"or", 8),
        (b"compoundor", 8),
    ];
    match lookup_norm_key(kind_raw, COND_KEYS) {
        Some(1) => Ok(TriggerCondition::HumanSteeringOverride {
            min_torque_nm: j_req_f64(val, "min_torque_nm")?,
        }),
        Some(2) => Ok(TriggerCondition::HumanBrakeOverride {
            min_decel_mps2: j_req_f64(val, "min_decel_mps2")?,
        }),
        Some(3) => Ok(TriggerCondition::ShadowPolicyDivergence {
            min_l2: j_req_f64(val, "min_l2")?,
            consecutive_frames: j_strict_opt_u32(val, "consecutive_frames")?.unwrap_or(1),
        }),
        Some(4) => Ok(TriggerCondition::TimeToCollisionBelow {
            max_ttc_s: j_req_f64(val, "max_ttc_s")?,
            min_ego_speed_mps: j_strict_opt_f64(val, "min_ego_speed_mps")?.unwrap_or(0.0),
        }),
        Some(5) => Ok(TriggerCondition::VoiceBargeInBurst {
            count_in_window: j_strict_opt_u32(val, "count_in_window")?
                .ok_or_else(|| inv_arg("count_in_window"))?,
            window_ms: j_strict_opt_i64(val, "window_ms")?
                .ok_or_else(|| inv_arg("window_ms"))?,
        }),
        Some(6) => {
            const OP_KEYS: &[(&[u8], u8)] = &[
                (b"gt", 1), (b">", 1),
                (b"ge", 2), (b"gte", 2), (b">=", 2),
                (b"lt", 3), (b"<", 3),
                (b"le", 4), (b"lte", 4), (b"<=", 4),
                (b"eq", 5), (b"==", 5),
                (b"ne", 6), (b"!=", 6),
            ];
            let metric = j_req_s(val, "metric")?;
            let op = match lookup_norm_key(j_str_req(val, "op")?, OP_KEYS) {
                Some(1) => ThresholdOp::Gt,
                Some(2) => ThresholdOp::Ge,
                Some(3) => ThresholdOp::Lt,
                Some(4) => ThresholdOp::Le,
                Some(5) => ThresholdOp::Eq,
                Some(6) => ThresholdOp::Ne,
                _ => return Err(inv_arg("unsupported threshold op")),
            };
            Ok(TriggerCondition::MetricThreshold {
                metric,
                op,
                value: j_req_f64(val, "value")?,
            })
        }
        Some(id @ (7 | 8)) => {
            let arr = val
                .get("conditions")
                .or_else(|| val.get("children"))
                .and_then(JsonValue::as_array)
                .ok_or_else(|| inv_arg("conditions"))?;
            let mut kids = Vec::with_capacity(arr.len());
            for child in arr {
                kids.push(parse_trigger_condition_json(child, depth + 1)?);
            }
            if id == 8 {
                Ok(TriggerCondition::CompoundOr(kids))
            } else {
                Ok(TriggerCondition::CompoundAnd(kids))
            }
        }
        _ => Err(inv_arg("unsupported trigger condition type")),
    }
}

#[inline(never)]
fn policy_summary_to_json(s: &PolicyDeploymentSummary) -> JsonValue {
    let mut m = BTreeMap::new();
    j_bool(&mut m, "ok", true);
    j_strs(
        &mut m,
        &[
            ("policy_id", &s.policy_id),
            ("policy_hash", &hex_encode(&s.policy_hash)),
        ],
    );
    j_set(
        &mut m,
        "previous_version",
        match s.previous_version {
            Some(v) => JsonValue::Int(v as i64),
            None => JsonValue::Null,
        },
    );
    j_ints(
        &mut m,
        &[
            ("new_version", s.new_version as i64),
            ("rule_count", s.rule_count as i64),
        ],
    );
    JsonValue::Object(m)
}

#[inline(never)]
fn trigger_event_to_json(ev: &TriggerEvent) -> JsonValue {
    let mut m = BTreeMap::new();
    j_str(&mut m, "rule_id", &ev.rule_id);
    j_str(&mut m, "policy_id", &ev.policy_id);
    j_ints(
        &mut m,
        &[
            ("policy_version", ev.policy_version as i64),
            ("priority", ev.priority as i64),
            ("triggered_at_ms", ev.triggered_at_ms),
            ("pre_trigger_ms", ev.pre_trigger_ms),
            ("post_trigger_ms", ev.post_trigger_ms),
        ],
    );
    j_bool(&mut m, "merged_into_active_clip", ev.merged_into_active_clip);
    JsonValue::Object(m)
}

#[inline(never)]
pub(crate) fn frozen_clips_batch_to_json(clips: &[FrozenClip]) -> JsonValue {
    let total_sealed_bytes: usize = clips.iter().map(FrozenClip::sealed_len).sum();
    let mut m = BTreeMap::new();
    j_ints(
        &mut m,
        &[
            ("clip_count", clips.len() as i64),
            ("total_sealed_bytes", total_sealed_bytes as i64),
        ],
    );
    j_set(
        &mut m,
        "clips",
        JsonValue::Array(clips.iter().map(frozen_clip_to_json).collect()),
    );
    JsonValue::Object(m)
}

#[inline(never)]
fn frozen_clip_to_json(clip: &FrozenClip) -> JsonValue {
    let mut m = BTreeMap::new();
    let cid = clip.clip_id_hex();
    let tdfr_b64 = base64_encode(&clip.sealed_bytes);
    j_strs(
        &mut m,
        &[
            ("clip_id", &cid),
            ("fleet_id", &clip.fleet_id),
            ("vehicle_or_node_id", &clip.vehicle_or_node_id),
            ("policy_id", &clip.policy_id),
            ("primary_rule_id", &clip.primary_rule_id),
            ("tdfr_b64", &tdfr_b64),
        ],
    );
    j_set(&mut m, "trigger_rule_ids", j_str_arr(&clip.trigger_rule_ids));
    j_ints(
        &mut m,
        &[
            ("policy_version", clip.policy_version as i64),
            ("priority", clip.priority as i64),
            ("triggered_at_ms", clip.triggered_at_ms),
            ("window_start_ms", clip.window_start_ms),
            ("window_end_ms", clip.window_end_ms),
            ("frame_count", clip.frame_count as i64),
            ("raw_payload_bytes", clip.raw_payload_bytes as i64),
            ("sealed_bytes_len", clip.sealed_len() as i64),
        ],
    );
    j_bool(&mut m, "encrypted", clip.encrypted);
    j_bool(&mut m, "compressed", clip.compressed);
    JsonValue::Object(m)
}

#[inline(never)]
fn sort_sync_merkle_nodes(list: &mut [([u8; 32], &MerkleNode)]) {
    heapsort_by(list, |a, b| a.1.depth.cmp(&b.1.depth).then_with(|| a.0.cmp(&b.0)));
}

#[inline(never)]
fn heapsort_ord<T: Ord>(s: &mut [T]) {
    heapsort_by(s, Ord::cmp);
}

/// Ultra-compact `O(N log N)` worst-case in-place heapsort (single non-generic core avoids
/// per-type monomorphization bloat in WASM).
#[inline]
pub(crate) fn heapsort_by<T>(s: &mut [T], mut cmp: impl FnMut(&T, &T) -> std::cmp::Ordering) {
    heapsort_core(s.len(), &mut |a, b, do_swap| {
        if do_swap {
            s.swap(a, b);
            false
        } else {
            cmp(&s[a], &s[b]).is_lt()
        }
    });
}

#[inline(never)]
fn heapsort_core(n: usize, op: &mut dyn FnMut(usize, usize, bool) -> bool) {
    if n <= 1 {
        return;
    }
    let mut start = n / 2;
    let mut end = n;
    let mut building = true;
    loop {
        let mut root = if building {
            if start == 0 {
                building = false;
                continue;
            }
            start -= 1;
            start
        } else {
            if end <= 1 {
                break;
            }
            end -= 1;
            op(0, end, true);
            0
        };
        loop {
            let child = (root << 1) + 1;
            if child >= end {
                break;
            }
            let mut swap = root;
            if op(swap, child, false) {
                swap = child;
            }
            if child + 1 < end && op(swap, child + 1, false) {
                swap = child + 1;
            }
            if swap == root {
                break;
            }
            op(root, swap, true);
            root = swap;
        }
    }
}

#[inline(never)]
pub(crate) fn hash_len_str(h: &mut Blake3Hasher, s: &str) {
    h.update(&(s.len() as u32).to_le_bytes());
    h.update(s.as_bytes());
}

#[inline]
fn hash_opt_str(h: &mut Blake3Hasher, s: Option<&str>) {
    if let Some(v) = s {
        h.update(&[1u8]);
        hash_len_str(h, v);
    } else {
        h.update(&[0u8]);
    }
}

#[inline]
fn hash_opt_hash(h: &mut Blake3Hasher, v: Option<[u8; 32]>) {
    if let Some(b) = v {
        h.update(&[1u8]);
        h.update(&b);
    } else {
        h.update(&[0u8]);
    }
}

#[inline]
fn canon_f64_bits(v: f64) -> u64 {
    if v == 0.0 { 0u64 } else { v.to_bits() }
}

#[inline]
fn canon_f32_bits(v: f32) -> u32 {
    if v == 0.0 { 0u32 } else { v.to_bits() }
}

#[inline]
fn is_prolly_boundary(key: &str, level: u8) -> bool {
    let h = blake3::hash(key.as_bytes());
    let off = ((level as usize) * 2) % 30;
    u16::from_le_bytes([h[off], h[off + 1]]) < PROLLY_BOUNDARY_THRESHOLD
}

#[inline(never)]
fn hash_prolly_leaf(entries: &[ProllyLeafEntry]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"TEDG-PROLLY-LEAF\0");
    h.update(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        hash_len_str(&mut h, &e.key);
        h.update(&e.version_hash);
    }
    h.finalize()
}

#[inline(never)]
fn hash_prolly_internal(level: u8, children: &[ProllyNodeRef]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"TEDG-PROLLY-NODE\0");
    h.update(&[level]);
    h.update(&(children.len() as u32).to_le_bytes());
    for c in children {
        hash_len_str(&mut h, &c.max_key);
        h.update(&c.subtree_hash);
        h.update(&c.item_count.to_le_bytes());
    }
    h.finalize()
}

fn prolly_key_wire_len(key: &str) -> usize {
    if (key.starts_with("chunk:") && key.len() == 70)
        || (key.starts_with("node:") && key.len() == 69)
    {
        33 // 1-byte namespace tag + 32-byte raw BLAKE3 hash
    } else {
        3 + key.len() // 1-byte tag + u16 len + UTF-8 id
    }
}

impl ProllyNodeRef {
    pub fn wire_bytes(&self) -> usize {
        32 + 4 + prolly_key_wire_len(&self.max_key)
    }

    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_str(&mut m, "max_key", &self.max_key);
        j_str(&mut m, "subtree_hash", &hex_encode(&self.subtree_hash));
        j_int(&mut m, "item_count", self.item_count as i64);
        JsonValue::Object(m)
    }
}

impl ProllySyncSummary {
    pub fn wire_bytes(&self) -> usize {
        37 + self.children.iter().map(ProllyNodeRef::wire_bytes).sum::<usize>()
    }

    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_str(&mut m, "root_hash", &hex_encode(&self.root_hash));
        j_ints(
            &mut m,
            &[
                ("height", self.height as i64),
                ("total_items", self.total_items as i64),
            ],
        );
        j_set(
            &mut m,
            "children",
            JsonValue::Array(self.children.iter().map(ProllyNodeRef::to_json).collect()),
        );
        JsonValue::Object(m)
    }
}

impl ProllyLeafEntry {
    pub fn wire_bytes(&self) -> usize {
        if (self.key.starts_with("chunk:") && self.key.len() == 70)
            || (self.key.starts_with("node:") && self.key.len() == 69)
        {
            33 // version_hash == key_hash
        } else {
            prolly_key_wire_len(&self.key) + 32
        }
    }
}

impl ProllyNodeDetail {
    /// Full binary wire size including `max_key` and `item_count` metadata on internal refs.
    pub fn wire_bytes(&self) -> usize {
        match self {
            Self::Internal { children, .. } => {
                35 + children.iter().map(ProllyNodeRef::wire_bytes).sum::<usize>()
            }
            Self::Leaf { entries, .. } => {
                34 + entries.iter().map(ProllyLeafEntry::wire_bytes).sum::<usize>()
            }
        }
    }

    /// Wire size during hash-only internal reconciliation rounds (`32 B` child hashes for internal
    /// nodes, full `(key, version_hash)` entries at leaves).
    fn reconcile_wire_bytes(&self) -> usize {
        match self {
            Self::Internal { children, .. } => 35 + children.len() * 32,
            Self::Leaf { entries, .. } => {
                34 + entries.iter().map(ProllyLeafEntry::wire_bytes).sum::<usize>()
            }
        }
    }

    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            Self::Internal {
                hash,
                level,
                children,
            } => {
                j_strs(&mut m, &[("hash", &hex_encode(hash)), ("kind", "internal")]);
                j_int(&mut m, "level", *level as i64);
                j_set(
                    &mut m,
                    "children",
                    JsonValue::Array(children.iter().map(ProllyNodeRef::to_json).collect()),
                );
            }
            Self::Leaf { hash, entries } => {
                j_strs(&mut m, &[("hash", &hex_encode(hash)), ("kind", "leaf")]);
                j_int(&mut m, "level", 0);
                j_set(
                    &mut m,
                    "entries",
                    JsonValue::Array(
                        entries
                            .iter()
                            .map(|e| {
                                let mut o = BTreeMap::new();
                                j_strs(
                                    &mut o,
                                    &[
                                        ("key", &e.key),
                                        ("version_hash", &hex_encode(&e.version_hash)),
                                    ],
                                );
                                JsonValue::Object(o)
                            })
                            .collect(),
                    ),
                );
            }
        }
        JsonValue::Object(m)
    }
}

impl ProllySyncTree {
    fn get_node(&self, hash: &[u8; 32]) -> Option<&ProllyStoredNode> {
        self.nodes
            .binary_search_by_key(hash, |(h, _)| *h)
            .ok()
            .map(|idx| &self.nodes[idx].1)
    }

    /// Build a deterministic content-defined Prolly-Tree from `(key, version_hash)` entries.
    /// Entries are sorted by `key` and deduplicated (keeping first) so the resulting tree is
    /// 100% history-independent.
    #[inline(never)]
    pub fn from_entries(entries: Vec<(String, [u8; 32])>) -> Self {
        let mut order: Vec<usize> = (0..entries.len()).collect();
        heapsort_by(&mut order, |&ia, &ib| {
            entries[ia].0.cmp(&entries[ib].0).then_with(|| ia.cmp(&ib))
        });
        order.dedup_by(|a, b| entries[*a].0 == entries[*b].0);
        if order.is_empty() {
            return Self {
                root_hash: blake3::hash(b"TEDG-PROLLY-EMPTY\0"),
                height: 0,
                total_items: 0,
                top_children: Vec::new(),
                nodes: Vec::new(),
            };
        }

        let total_items = order.len().min(u32::MAX as usize) as u32;
        let mut nodes: Vec<([u8; 32], ProllyStoredNode)> = Vec::new();

        // Level 0: content-defined leaf nodes (min=4, max=64, boundary p=1/16)
        let mut cur_refs: Vec<ProllyNodeRef> = Vec::new();
        let mut cur_leaf: Vec<ProllyLeafEntry> = Vec::with_capacity(PROLLY_MAX_ENTRIES);
        let push_leaf = |leaf: Vec<ProllyLeafEntry>,
                         nodes: &mut Vec<([u8; 32], ProllyStoredNode)>,
                         refs: &mut Vec<ProllyNodeRef>| {
            let hash = hash_prolly_leaf(&leaf);
            let max_key = leaf.last().unwrap().key.clone();
            let item_count = leaf.len() as u32;
            nodes.push((hash, ProllyStoredNode::Leaf { entries: leaf }));
            refs.push(ProllyNodeRef {
                max_key,
                subtree_hash: hash,
                item_count,
            });
        };
        for idx in order {
            let (ref key_ref, version_hash) = entries[idx];
            let key = key_ref.clone();
            let split_hit = cur_leaf.len() + 1 >= PROLLY_MAX_ENTRIES
                || (cur_leaf.len() + 1 >= PROLLY_MIN_ENTRIES && is_prolly_boundary(&key, 0));
            cur_leaf.push(ProllyLeafEntry { key, version_hash });
            if split_hit {
                let finished = std::mem::replace(&mut cur_leaf, Vec::with_capacity(PROLLY_MAX_ENTRIES));
                push_leaf(finished, &mut nodes, &mut cur_refs);
            }
        }
        if !cur_leaf.is_empty() {
            push_leaf(cur_leaf, &mut nodes, &mut cur_refs);
        }

        // Internal levels 1..H until a single root remains
        let mut level = 0u8;
        let push_internal = |lvl: u8,
                             children: Vec<ProllyNodeRef>,
                             nodes: &mut Vec<([u8; 32], ProllyStoredNode)>,
                             refs: &mut Vec<ProllyNodeRef>| {
            let hash = hash_prolly_internal(lvl, &children);
            let max_key = children.last().unwrap().max_key.clone();
            let item_count = children
                .iter()
                .map(|c| c.item_count)
                .fold(0u32, u32::saturating_add);
            nodes.push((hash, ProllyStoredNode::Internal { level: lvl, children }));
            refs.push(ProllyNodeRef {
                max_key,
                subtree_hash: hash,
                item_count,
            });
        };
        while cur_refs.len() > 1 {
            level = level.saturating_add(1);
            let mut next_refs: Vec<ProllyNodeRef> = Vec::new();
            let mut cur_children: Vec<ProllyNodeRef> = Vec::with_capacity(PROLLY_MAX_ENTRIES);
            for r in cur_refs {
                let split_hit = cur_children.len() + 1 >= PROLLY_MAX_ENTRIES
                    || (cur_children.len() + 1 >= PROLLY_MIN_ENTRIES
                        && is_prolly_boundary(&r.max_key, level));
                cur_children.push(r);
                if split_hit {
                    let finished = std::mem::replace(
                        &mut cur_children,
                        Vec::with_capacity(PROLLY_MAX_ENTRIES),
                    );
                    push_internal(level, finished, &mut nodes, &mut next_refs);
                }
            }
            if !cur_children.is_empty() {
                push_internal(level, cur_children, &mut nodes, &mut next_refs);
            }
            cur_refs = next_refs;
        }

        heapsort_by(&mut nodes, |a, b| a.0.cmp(&b.0));
        nodes.dedup_by(|a, b| a.0 == b.0);

        let root_ref = cur_refs.pop().unwrap();
        let root_hash = root_ref.subtree_hash;
        let height = level.saturating_add(1);
        let top_children = match nodes
            .binary_search_by_key(&root_hash, |(h, _)| *h)
            .ok()
            .map(|i| &nodes[i].1)
        {
            Some(ProllyStoredNode::Internal { children, .. }) => children.clone(),
            _ => vec![root_ref],
        };

        Self {
            root_hash,
            height,
            total_items,
            top_children,
            nodes,
        }
    }

    pub fn root_hash(&self) -> [u8; 32] {
        self.root_hash
    }

    pub fn height(&self) -> u8 {
        self.height
    }

    pub fn total_items(&self) -> u32 {
        self.total_items
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn summary(&self) -> ProllySyncSummary {
        ProllySyncSummary {
            root_hash: self.root_hash,
            height: self.height,
            total_items: self.total_items,
            children: self.top_children.clone(),
        }
    }

    /// Return bounded node details for requested hashes (deduplicated & capped against DoS).
    #[inline(never)]
    pub fn children_for_hashes(&self, parent_hashes: &[[u8; 32]]) -> Vec<ProllyNodeDetail> {
        let mut seen =
            Hash32Set::with_capacity(parent_hashes.len().min(MAX_PROLLY_REQUEST_HASHES));
        let mut out = Vec::new();
        let mut total_items_returned = 0usize;

        for &h in parent_hashes {
            if seen.len() >= MAX_PROLLY_REQUEST_HASHES {
                break;
            }
            if !seen.insert(h) {
                continue;
            }
            let Some(node) = self.get_node(&h) else {
                continue;
            };
            let item_len = match node {
                ProllyStoredNode::Internal { children, .. } => children.len(),
                ProllyStoredNode::Leaf { entries } => entries.len(),
            };
            if total_items_returned + item_len > MAX_PROLLY_RESPONSE_ITEMS {
                break;
            }
            total_items_returned += item_len;
            match node {
                ProllyStoredNode::Internal { level, children } => {
                    out.push(ProllyNodeDetail::Internal {
                        hash: h,
                        level: *level,
                        children: children.clone(),
                    });
                }
                ProllyStoredNode::Leaf { entries } => {
                    out.push(ProllyNodeDetail::Leaf {
                        hash: h,
                        entries: entries.clone(),
                    });
                }
            }
        }
        out
    }

    #[inline(never)]
    fn expand_internal_local(&self, hashes: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        for h in hashes {
            if let Some(ProllyStoredNode::Internal { children, .. }) = self.get_node(h) {
                for c in children {
                    out.push(c.subtree_hash);
                }
            }
        }
        out
    }

    #[inline(never)]
    fn collect_all_keys(&self) -> Vec<String> {
        if self.total_items == 0 {
            return Vec::new();
        }
        let mut frontier = vec![self.root_hash];
        let mut lvl = self.height - 1;
        while lvl > 0 {
            frontier = self.expand_internal_local(&frontier);
            lvl -= 1;
        }
        let mut keys = Vec::with_capacity(self.total_items as usize);
        for h in frontier {
            if let Some(ProllyStoredNode::Leaf { entries }) = self.get_node(&h) {
                for e in entries {
                    keys.push(e.key.clone());
                }
            }
        }
        keys
    }
}

/// Multi-round `O(d log N)` Prolly-Tree set reconciliation between `local` and `remote`.
/// Returns exact `missing_on_remote` keys, `missing_on_local` keys, protocol round count,
/// and exact canonical wire bytes exchanged across all rounds.
#[inline(never)]
pub fn prolly_reconcile_diff(
    local: &ProllySyncTree,
    remote: &ProllySyncTree,
) -> ProllyDiffStats {
    let remote_summary = remote.summary();
    let mut handshake_bytes = remote_summary.wire_bytes();
    let mut rounds = 1usize;

    if local.root_hash == remote_summary.root_hash {
        return ProllyDiffStats {
            missing_on_remote: Vec::new(),
            missing_on_local: Vec::new(),
            rounds,
            handshake_bytes_exchanged: handshake_bytes,
        };
    }

    if remote_summary.total_items == 0 {
        return ProllyDiffStats {
            missing_on_remote: local.collect_all_keys(),
            missing_on_local: Vec::new(),
            rounds,
            handshake_bytes_exchanged: handshake_bytes,
        };
    }

    let fetch_remote = |hashes: &[[u8; 32]],
                        rounds: &mut usize,
                        bytes: &mut usize|
     -> Vec<ProllyNodeDetail> {
        let mut all_details = Vec::new();
        for batch in hashes.chunks(MAX_PROLLY_REQUEST_HASHES) {
            *rounds += 1;
            *bytes += batch.len() * 32;
            let details = remote.children_for_hashes(batch);
            for d in &details {
                *bytes += d.reconcile_wire_bytes();
            }
            all_details.extend(details);
        }
        all_details
    };

    let (mut r_level, mut r_frontier): (u8, Vec<[u8; 32]>) = if remote_summary.height <= 1 {
        (0, vec![remote_summary.root_hash])
    } else {
        (
            remote_summary.height - 2,
            remote_summary
                .children
                .iter()
                .map(|c| c.subtree_hash)
                .collect(),
        )
    };

    let (mut l_level, mut l_frontier): (u8, Vec<[u8; 32]>) = if local.total_items == 0 {
        (0, Vec::new())
    } else {
        let mut lv = local.height - 1;
        let mut fr = vec![local.root_hash];
        while lv > r_level {
            fr = local.expand_internal_local(&fr);
            lv -= 1;
        }
        (lv, fr)
    };

    loop {
        if r_level > l_level {
            let details = fetch_remote(&r_frontier, &mut rounds, &mut handshake_bytes);
            let mut next_r = Vec::new();
            for d in details {
                if let ProllyNodeDetail::Internal { children, .. } = d {
                    for c in children {
                        next_r.push(c.subtree_hash);
                    }
                }
            }
            r_frontier = next_r;
            r_level -= 1;
            continue;
        }

        // Exact subtree hash cancellation at matching level `l_level == r_level`
        let mut r_set = Hash32Set::with_capacity(r_frontier.len());
        for &h in &r_frontier {
            r_set.insert(h);
        }
        let mut l_set = Hash32Set::with_capacity(l_frontier.len());
        for &h in &l_frontier {
            l_set.insert(h);
        }
        l_frontier.retain(|h| !r_set.contains(h));
        r_frontier.retain(|h| !l_set.contains(h));

        if l_level == 0 {
            break;
        }

        l_frontier = local.expand_internal_local(&l_frontier);
        if !r_frontier.is_empty() {
            let details = fetch_remote(&r_frontier, &mut rounds, &mut handshake_bytes);
            let mut next_r = Vec::new();
            for d in details {
                if let ProllyNodeDetail::Internal { children, .. } = d {
                    for c in children {
                        next_r.push(c.subtree_hash);
                    }
                }
            }
            r_frontier = next_r;
        }
        l_level -= 1;
        r_level -= 1;
    }

    #[inline(never)]
    fn sort_dedup_last(entries: &mut Vec<(String, [u8; 32], usize)>) {
        heapsort_by(entries, |a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
        let mut w = 0usize;
        for r in 0..entries.len() {
            if w > 0 && entries[w - 1].0 == entries[r].0 {
                entries[w - 1] = entries[r].clone();
            } else {
                if w != r {
                    entries.swap(w, r);
                }
                w += 1;
            }
        }
        entries.truncate(w);
    }

    let mut local_entries: Vec<(String, [u8; 32], usize)> = Vec::new();
    for h in &l_frontier {
        if let Some(ProllyStoredNode::Leaf { entries }) = local.get_node(h) {
            for e in entries {
                let seq = local_entries.len();
                local_entries.push((e.key.clone(), e.version_hash, seq));
            }
        }
    }
    sort_dedup_last(&mut local_entries);

    let mut remote_entries: Vec<(String, [u8; 32], usize)> = Vec::new();
    if !r_frontier.is_empty() {
        let details = fetch_remote(&r_frontier, &mut rounds, &mut handshake_bytes);
        for d in details {
            if let ProllyNodeDetail::Leaf { entries, .. } = d {
                for e in entries {
                    let seq = remote_entries.len();
                    remote_entries.push((e.key, e.version_hash, seq));
                }
            }
        }
    }
    sort_dedup_last(&mut remote_entries);

    let mut missing_on_remote = Vec::new();
    let mut missing_on_local = Vec::new();
    let (mut li, mut ri) = (0usize, 0usize);
    while li < local_entries.len() && ri < remote_entries.len() {
        match local_entries[li].0.cmp(&remote_entries[ri].0) {
            std::cmp::Ordering::Less => {
                missing_on_remote.push(local_entries[li].0.clone());
                li += 1;
            }
            std::cmp::Ordering::Greater => {
                missing_on_local.push(remote_entries[ri].0.clone());
                ri += 1;
            }
            std::cmp::Ordering::Equal => {
                if local_entries[li].1 != remote_entries[ri].1 {
                    missing_on_remote.push(local_entries[li].0.clone());
                    missing_on_local.push(remote_entries[ri].0.clone());
                }
                li += 1;
                ri += 1;
            }
        }
    }
    while li < local_entries.len() {
        missing_on_remote.push(local_entries[li].0.clone());
        li += 1;
    }
    while ri < remote_entries.len() {
        missing_on_local.push(remote_entries[ri].0.clone());
        ri += 1;
    }

    ProllyDiffStats {
        missing_on_remote,
        missing_on_local,
        rounds,
        handshake_bytes_exchanged: handshake_bytes,
    }
}

#[inline(never)]
pub(crate) fn compute_merkle_node_hash(parent: Option<[u8; 32]>, role: &str, content: &[u8]) -> [u8; 32] {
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

/// Start of the temporary file names for a snapshot at `path`; `<process id>.<counter>` follows.
#[cfg(not(target_arch = "wasm32"))]
fn snapshot_temp_prefix(path: &Path) -> std::ffi::OsString {
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(path.file_name().unwrap_or("edge".as_ref()));
    prefix.push(".tedge.tmp.");
    prefix
}

/// Remove temporary snapshot files that a killed process left beside `path`. Call it only while
/// the writer lock of `path` is held: every writer of these names takes that lock first.
#[cfg(not(target_arch = "wasm32"))]
fn remove_stale_snapshot_temps(path: &Path) {
    let prefix = snapshot_temp_prefix(path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let is_number = |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
    for entry in fs::read_dir(parent).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let ours = name
            .as_encoded_bytes()
            .strip_prefix(prefix.as_encoded_bytes())
            .and_then(|rest| {
                let dot = rest.iter().position(|b| *b == b'.')?;
                Some((&rest[..dot], &rest[dot + 1..]))
            })
            .is_some_and(|(pid, seq)| is_number(pid) && is_number(seq));
        // `file_type` does not follow symlinks, so only regular files are removed.
        if ours && entry.file_type().is_ok_and(|t| t.is_file()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

// The file sync doesn't persist the rename. Recovery can also see a rename left by
// an interrupted checkpoint, so it needs the same barrier before clearing a stale WAL.
#[cfg(all(unix, not(target_arch = "wasm32")))]
fn sync_snapshot_parent(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let synced = fs::File::open(parent)?.sync_all();
    #[cfg(test)]
    let synced = synced.and_then(|()| {
        tests::AFTER_SNAPSHOT_DIR_SYNC
            .take()
            .map_or(Ok(()), |probe| probe(parent))
    });
    synced.map_err(DbError::from)
}

#[cfg(not(target_arch = "wasm32"))]
fn read_snapshot_file_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(inv_arg(".tedge path must be a regular file"));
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
    Ok(bytes)
}

#[cfg(not(target_arch = "wasm32"))]
fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(inv_arg("WAL path must be a regular file"));
    }
    if meta.len() > max_bytes as u64 {
        return Err(too_large("WAL file exceeds safety cap"));
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(too_large("WAL file exceeded safety cap during read"));
    }
    Ok(bytes)
}

fn write_f32_slice(out: &mut Vec<u8>, vals: &[f32]) {
    v_enc(vals.len() as u64, out);
    for &v in vals {
        write_f32(out, v);
    }
}

fn read_f32_slice(data: &[u8], pos: &mut usize) -> Result<Vec<f32>> {
    let len = read_count(data, pos)?;
    let bytes_needed = len
        .checked_mul(4)
        .ok_or_else(|| corrupt("f32 slice length overflow"))?;
    if bytes_needed > MAX_EDGE_WAL_FRAME_BYTES || pos.checked_add(bytes_needed).is_none_or(|e| e > data.len()) {
        return Err(corrupt("unexpected EOF reading f32 slice"));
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
    write_f64(out, meta.latency_ms);
    v_enc(meta.input_tokens, out);
    v_enc(meta.output_tokens, out);
    write_f64(out, meta.cost_usd);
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
    let input_tokens = v_dec(data, pos)?;
    let output_tokens = v_dec(data, pos)?;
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
    v_enc(ts, &mut p);
    encode_span_meta_wal(&mut p, meta);
    if let Some((prefix_head, tail)) = msg_tail {
        p.push(1u8);
        write_opt_hash(&mut p, prefix_head);
        v_enc(tail.len() as u64, &mut p);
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
pub(crate) fn j_set(m: &mut BTreeMap<String, JsonValue>, k: &str, v: JsonValue) {
    m.insert(k.to_string(), v);
}

#[inline(never)]
fn j_opt_f64(v: &JsonValue, k: &str) -> f64 {
    v.get(k).and_then(JsonValue::as_f64).unwrap_or(0.0)
}

#[inline(never)]
pub(crate) fn j_strs(m: &mut BTreeMap<String, JsonValue>, pairs: &[(&str, &str)]) {
    for &(k, v) in pairs {
        j_str(m, k, v);
    }
}

#[inline(never)]
pub(crate) fn j_str(m: &mut BTreeMap<String, JsonValue>, k: &str, v: &str) {
    j_set(m, k, JsonValue::String(v.to_string()));
}

#[inline(never)]
pub(crate) fn j_opt_str(m: &mut BTreeMap<String, JsonValue>, k: &str, v: &Option<String>) {
    if let Some(s) = v {
        j_str(m, k, s);
    }
}

#[inline(never)]
pub(crate) fn j_int(m: &mut BTreeMap<String, JsonValue>, k: &str, v: i64) {
    j_set(m, k, JsonValue::Int(v));
}

#[inline(never)]
pub(crate) fn j_ints(m: &mut BTreeMap<String, JsonValue>, pairs: &[(&str, i64)]) {
    for &(k, v) in pairs {
        j_int(m, k, v);
    }
}

#[inline(never)]
pub(crate) fn j_f64(m: &mut BTreeMap<String, JsonValue>, k: &str, v: f64) {
    j_set(m, k, JsonValue::Float(v));
}

#[inline(never)]
pub(crate) fn j_f64s(m: &mut BTreeMap<String, JsonValue>, pairs: &[(&str, f64)]) {
    for &(k, v) in pairs {
        j_f64(m, k, v);
    }
}

#[inline(never)]
pub(crate) fn j_bool(m: &mut BTreeMap<String, JsonValue>, k: &str, v: bool) {
    j_set(m, k, JsonValue::Bool(v));
}

#[inline(never)]
pub(crate) fn j_str_arr(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().cloned().map(JsonValue::String).collect())
}

#[inline(never)]
pub(crate) fn j_str_opt<'a>(v: &'a JsonValue, k: &str) -> Option<&'a str> {
    v.get(k).and_then(JsonValue::as_str)
}

#[inline(never)]
pub(crate) fn j_str_req<'a>(v: &'a JsonValue, k: &str) -> Result<&'a str> {
    j_str_opt(v, k).ok_or_else(|| inv_arg(k))
}

#[inline(never)]
pub(crate) fn j_opt_s(v: &JsonValue, k: &str) -> Option<String> {
    j_str_opt(v, k).map(String::from)
}

#[inline(never)]
pub(crate) fn j_req_s(v: &JsonValue, k: &str) -> Result<String> {
    j_str_req(v, k).map(String::from)
}

#[inline(never)]
pub(crate) fn j_u64(v: &JsonValue, k: &str) -> u64 {
    v.get(k).and_then(JsonValue::as_u64).unwrap_or(0)
}

impl EdgeWalStats {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_bool(&mut m, "enabled", self.enabled);
        j_bool(&mut m, "persistent_file", self.persistent_file);
        j_bool(&mut m, "sync_on_append", self.sync_on_append);
        j_bool(&mut m, "needs_checkpoint", self.needs_checkpoint);
        j_ints(
            &mut m,
            &[
                ("wal_seq", self.wal_seq as i64),
                ("checkpoint_attempts", self.checkpoint_attempts as i64),
                ("effective_checkpoint_threshold_bytes", self.effective_checkpoint_threshold_bytes as i64),
                ("snapshot_bytes_upper_bound", self.snapshot_bytes_upper_bound as i64),
                ("max_store_bytes", self.max_store_bytes as i64),
                ("frames_since_checkpoint", self.frames_since_checkpoint as i64),
                ("bytes_since_checkpoint", self.bytes_since_checkpoint as i64),
                (
                    "checkpoint_threshold_bytes",
                    self.checkpoint_threshold_bytes as i64,
                ),
                ("total_checkpoints", self.total_checkpoints as i64),
                ("recovered_frames", self.recovered_frames as i64),
                ("truncated_tail_bytes", self.truncated_tail_bytes as i64),
            ],
        );
        j_opt_str(&mut m, "last_error", &self.last_error);
        JsonValue::Object(m)
    }
}

impl EdgeWalReplayReport {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_ints(
            &mut m,
            &[
                ("frames_replayed", self.frames_replayed as i64),
                ("valid_bytes", self.valid_bytes as i64),
                ("truncated_tail_bytes", self.truncated_tail_bytes as i64),
                ("last_seq", self.last_seq as i64),
            ],
        );
        JsonValue::Object(m)
    }
}

impl EdgeCheckpointReport {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_bool(&mut m, "ok", true);
        j_ints(
            &mut m,
            &[
                ("snapshot_bytes", self.snapshot_bytes as i64),
                ("wal_bytes_cleared", self.wal_bytes_cleared as i64),
                ("wal_frames_cleared", self.wal_frames_cleared as i64),
                ("total_checkpoints", self.total_checkpoints as i64),
            ],
        );
        JsonValue::Object(m)
    }
}

impl EdgeSyncManifest {
    #[inline(never)]
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        if val.as_object().is_none() {
            return Err(inv_arg("receiver manifest must be an object"));
        }
        let mut m = Self {
            sync_seq: j_u64(val, "sync_seq"),
            ..Default::default()
        };
        for (field, dst) in [
            ("chunk_hashes", &mut m.chunk_hashes),
            ("merkle_heads", &mut m.merkle_heads),
            ("span_ids", &mut m.span_ids),
            ("span_hashes", &mut m.span_hashes),
            ("memory_ids", &mut m.memory_ids),
            ("memory_hashes", &mut m.memory_hashes),
            ("edge_hashes", &mut m.edge_hashes),
            ("blob_hashes", &mut m.blob_hashes),
        ] {
            if let Some(value) = val.get(field) {
                let items = value
                    .as_array()
                    .ok_or_else(|| inv_arg("expected manifest array"))?;
                dst.reserve(items.len());
                for item in items {
                    let s = item
                        .as_str()
                        .ok_or_else(|| inv_arg("manifest entry must be a string"))?;
                    dst.push(s.to_owned());
                }
            }
        }
        Ok(m)
    }

    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        for (k, v) in [
            ("chunk_hashes", &self.chunk_hashes),
            ("merkle_heads", &self.merkle_heads),
            ("span_ids", &self.span_ids),
            ("span_hashes", &self.span_hashes),
            ("memory_hashes", &self.memory_hashes),
            ("edge_hashes", &self.edge_hashes),
            ("blob_hashes", &self.blob_hashes),
            ("memory_ids", &self.memory_ids),
        ] {
            j_set(&mut m, k, j_str_arr(v));
        }
        j_int(&mut m, "sync_seq", self.sync_seq as i64);
        JsonValue::Object(m)
    }
}

impl EdgeSyncDelta {
    pub fn check_page(&self) -> Result<()> {
        if self.has_more && self.next_cursor.is_none() {
            return Err(too_large("a single sync item exceeds page limits"));
        }
        Ok(())
    }

    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_ints(
            &mut m,
            &[
                ("sync_seq", self.sync_seq as i64),
                ("from_span_count", self.from_span_count as i64),
            ],
        );
        j_bool(&mut m, "has_more", self.has_more);
        if let Some(cursor) = self.next_cursor {
            j_int(&mut m, "next_cursor", cursor as i64);
        }
        let mut chunks = Vec::with_capacity(self.chunks.len());
        for c in &self.chunks {
            let mut o = BTreeMap::new();
            j_strs(
                &mut o,
                &[("hash", &c.hash), ("lz4_b64", &base64_encode(&c.lz4_bytes))],
            );
            j_int(&mut o, "raw_len", c.raw_len as i64);
            chunks.push(JsonValue::Object(o));
        }
        j_set(&mut m, "chunks", JsonValue::Array(chunks));
        let mut blobs = Vec::with_capacity(self.blobs.len());
        for b in &self.blobs {
            let mut o = BTreeMap::new();
            j_str(&mut o, "hash", &b.hash);
            j_int(&mut o, "raw_len", b.raw_len as i64);
            j_set(&mut o, "chunk_hashes", j_str_arr(&b.chunk_hashes));
            blobs.push(JsonValue::Object(o));
        }
        j_set(&mut m, "blobs", JsonValue::Array(blobs));
        let mut nodes = Vec::with_capacity(self.merkle_nodes.len());
        for n in &self.merkle_nodes {
            let mut o = BTreeMap::new();
            j_strs(
                &mut o,
                &[
                    ("hash", &n.hash),
                    ("role", &n.role),
                    ("content_blob", &n.content_blob),
                ],
            );
            j_opt_str(&mut o, "parent", &n.parent);
            j_ints(
                &mut o,
                &[
                    ("depth", n.depth as i64),
                    ("raw_len", n.raw_len as i64),
                    ("token_est", n.token_est as i64),
                ],
            );
            nodes.push(JsonValue::Object(o));
        }
        j_set(&mut m, "merkle_nodes", JsonValue::Array(nodes));
        let mut spans = Vec::with_capacity(self.spans.len());
        for s in &self.spans {
            let mut o = BTreeMap::new();
            j_strs(
                &mut o,
                &[
                    ("span_id", &s.span_id),
                    ("trace_id", &s.trace_id),
                    ("name", &s.name),
                    ("kind", &s.kind),
                    ("status", &s.status),
                ],
            );
            for (k, v) in [
                ("parent_span_id", &s.parent_span_id),
                ("model", &s.model),
                ("tool_name", &s.tool_name),
                ("tool_args_blob", &s.tool_args_blob),
                ("tool_result_blob", &s.tool_result_blob),
                ("error_blob", &s.error_blob),
                ("prompt_head_hash", &s.prompt_head_hash),
                ("output_blob", &s.output_blob),
                ("attrs_blob", &s.attrs_blob),
            ] {
                j_opt_str(&mut o, k, v);
            }
            j_ints(
                &mut o,
                &[
                    ("timestamp_ms", s.timestamp_ms as i64),
                    ("input_tokens", s.input_tokens as i64),
                    ("output_tokens", s.output_tokens as i64),
                ],
            );
            j_f64s(&mut o, &[("latency_ms", s.latency_ms), ("cost_usd", s.cost_usd)]);
            spans.push(JsonValue::Object(o));
        }
        j_set(&mut m, "spans", JsonValue::Array(spans));
        let mut mems = Vec::with_capacity(self.memories.len());
        for mem in &self.memories {
            let mut o = BTreeMap::new();
            j_strs(
                &mut o,
                &[
                    ("id", &mem.id),
                    ("user_id", &mem.user_id),
                    ("content_blob", &mem.content_blob),
                ],
            );
            j_opt_str(&mut o, "content", &mem.content_override);
            if let Some(ref emb) = mem.embedding {
                let mut ev = Vec::with_capacity(emb.len());
                for &v in emb {
                    ev.push(JsonValue::Float(v as f64));
                }
                j_set(&mut o, "embedding", JsonValue::Array(ev));
            }
            j_ints(
                &mut o,
                &[
                    ("valid_from_ms", mem.valid_from_ms as i64),
                    ("ingested_at_ms", mem.ingested_at_ms as i64),
                ],
            );
            if let Some(vu) = mem.valid_until_ms {
                j_int(&mut o, "valid_until_ms", vu as i64);
            }
            j_f64(&mut o, "importance", mem.importance as f64);
            mems.push(JsonValue::Object(o));
        }
        j_set(&mut m, "memories", JsonValue::Array(mems));
        let mut edges = Vec::with_capacity(self.memory_edges.len());
        for e in &self.memory_edges {
            let mut o = BTreeMap::new();
            j_strs(
                &mut o,
                &[
                    ("from_id", &e.from_id),
                    ("relation", &e.relation),
                    ("to_id", &e.to_id),
                ],
            );
            edges.push(JsonValue::Object(o));
        }
        j_set(&mut m, "memory_edges", JsonValue::Array(edges));
        JsonValue::Object(m)
    }

    #[inline(never)]
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        if val.as_object().is_none() {
            return Err(inv_arg("sync delta must be a JSON object"));
        }
        let opt_s_def = |v: &JsonValue, k: &str, d: &str| -> String {
            j_opt_s(v, k).unwrap_or_else(|| d.to_string())
        };
        let mut out = Self {
            sync_seq: j_u64(val, "sync_seq"),
            from_span_count: j_u64(val, "from_span_count") as usize,
            has_more: val.get("has_more").and_then(JsonValue::as_bool).unwrap_or(false),
            next_cursor: val
                .get("next_cursor")
                .and_then(JsonValue::as_u64)
                .and_then(|v| usize::try_from(v).ok()),
            ..Default::default()
        };

        if let Some(arr) = j_bounded_arr(val, "chunks")? {
            for item in arr {
                let hash = j_req_s(item, "hash")?;
                let (raw_len, lz4_bytes) = if let Some(b64) = j_opt_s(item, "lz4_b64") {
                    let rl_u64 = item
                        .get("raw_len")
                        .and_then(JsonValue::as_u64)
                        .ok_or_else(|| inv_arg("missing 'raw_len'"))?;
                    let raw_len = u32::try_from(rl_u64)
                        .map_err(|_| too_large("chunk raw_len exceeds u32"))?;
                    if raw_len > MAX_STORED_CHUNK_RAW_BYTES
                        || b64.len() > (MAX_STORED_CHUNK_RAW_BYTES as usize) * 2
                    {
                        return Err(too_large("chunk exceeds cap"));
                    }
                    (raw_len, base64_decode(&b64)?)
                } else if let Some(b64) = j_opt_s(item, "data_b64") {
                    if b64.len() > ((MAX_STORED_CHUNK_RAW_BYTES as usize) * 4) / 3 + 64 {
                        return Err(too_large("chunk exceeds cap"));
                    }
                    let raw = base64_decode(&b64)?;
                    let raw_len = u32::try_from(raw.len())
                        .map_err(|_| too_large("chunk raw_len exceeds u32"))?;
                    if raw_len > MAX_STORED_CHUNK_RAW_BYTES {
                        return Err(too_large("chunk exceeds cap"));
                    }
                    (raw_len, lz4::compress(&raw))
                } else {
                    return Err(inv_arg("missing chunk payload"));
                };
                out.chunks.push(EdgeSyncChunk { hash, raw_len, lz4_bytes });
            }
        }

        if let Some(arr) = j_bounded_arr(val, "blobs")? {
            for item in arr {
                let hash = j_req_s(item, "hash")?;
                let raw_len = j_u64(item, "raw_len");
                if raw_len > MAX_EDGE_SNAPSHOT_BYTES as u64 {
                    return Err(too_large("sync blob exceeds snapshot cap"));
                }
                let mut chunk_hashes = Vec::new();
                if let Some(a) = j_bounded_arr(item, "chunk_hashes")? {
                    chunk_hashes.reserve(a.len().min(MAX_INITIAL_CAPACITY));
                    for x in a {
                        let s = x.as_str().ok_or_else(|| {
                            inv_arg("chunk_hashes entries must be strings")
                        })?;
                        chunk_hashes.push(s.to_string());
                    }
                }
                out.blobs.push(EdgeSyncBlob { hash, raw_len, chunk_hashes });
            }
        }

        if let Some(arr) = j_bounded_arr(val, "merkle_nodes")? {
            let to_u32 = |n: u64| u32::try_from(n).map_err(|_| too_large("merkle node field exceeds u32"));
            for item in arr {
                out.merkle_nodes.push(EdgeSyncMerkleNode {
                    hash: j_req_s(item, "hash")?,
                    parent: j_opt_s(item, "parent"),
                    depth: to_u32(j_u64(item, "depth").max(1))?,
                    role: opt_s_def(item, "role", "user"),
                    content_blob: j_req_s(item, "content_blob")?,
                    raw_len: to_u32(j_u64(item, "raw_len"))?,
                    token_est: to_u32(j_u64(item, "token_est"))?,
                });
            }
        }

        if let Some(arr) = j_bounded_arr(val, "spans")? {
            for item in arr {
                out.spans.push(EdgeSyncSpan {
                    span_id: j_req_s(item, "span_id")?,
                    trace_id: j_opt_s(item, "trace_id").unwrap_or_default(),
                    parent_span_id: j_opt_s(item, "parent_span_id"),
                    name: opt_s_def(item, "name", "span"),
                    kind: opt_s_def(item, "kind", "llm"),
                    model: j_opt_s(item, "model"),
                    tool_name: j_opt_s(item, "tool_name"),
                    tool_args_blob: j_opt_s(item, "tool_args_blob"),
                    tool_result_blob: j_opt_s(item, "tool_result_blob"),
                    status: opt_s_def(item, "status", "ok"),
                    error_blob: j_opt_s(item, "error_blob"),
                    timestamp_ms: j_u64(item, "timestamp_ms"),
                    latency_ms: j_opt_f64(item, "latency_ms"),
                    input_tokens: j_u64(item, "input_tokens"),
                    output_tokens: j_u64(item, "output_tokens"),
                    cost_usd: j_opt_f64(item, "cost_usd"),
                    prompt_head_hash: j_opt_s(item, "prompt_head_hash"),
                    output_blob: j_opt_s(item, "output_blob"),
                    attrs_blob: j_opt_s(item, "attrs_blob"),
                });
            }
        }

        if let Some(arr) = j_bounded_arr(val, "memories")? {
            for item in arr {
                let embedding = if let Some(a) = j_bounded_arr(item, "embedding")? {
                    let mut v = Vec::with_capacity(a.len().min(MAX_INITIAL_CAPACITY));
                    for el in a {
                        let f = el.as_f64().ok_or_else(|| {
                            inv_arg("embedding element must be numeric")
                        })?;
                        v.push(f as f32);
                    }
                    Some(v)
                } else {
                    None
                };
                out.memories.push(EdgeSyncMemory {
                    id: j_req_s(item, "id")?,
                    user_id: opt_s_def(item, "user_id", "default"),
                    content_blob: j_opt_s(item, "content_blob").unwrap_or_default(),
                    content_override: j_opt_s(item, "content"),
                    embedding,
                    valid_from_ms: j_u64(item, "valid_from_ms"),
                    valid_until_ms: item.get("valid_until_ms").and_then(JsonValue::as_u64),
                    ingested_at_ms: j_u64(item, "ingested_at_ms"),
                    importance: item
                        .get("importance")
                        .and_then(JsonValue::as_f64)
                        .unwrap_or(0.5) as f32,
                });
            }
        }

        if let Some(arr) = j_bounded_arr(val, "memory_edges")? {
            for item in arr {
                if let (Some(from_id), Some(relation), Some(to_id)) = (
                    j_opt_s(item, "from_id"),
                    j_opt_s(item, "relation"),
                    j_opt_s(item, "to_id"),
                ) {
                    out.memory_edges
                        .push(EdgeMemoryEdge { from_id, relation, to_id });
                }
            }
        }

        Ok(out)
    }
}

#[inline(never)]
fn j_bounded_arr<'a>(val: &'a JsonValue, k: &str) -> Result<Option<&'a [JsonValue]>> {
    let Some(arr) = val.get(k).and_then(JsonValue::as_array) else {
        return Ok(None);
    };
    if arr.len() > MAX_SYNC_DELTA_ITEMS {
        return Err(too_large("sync delta item count exceeds safety cap"));
    }
    Ok(Some(arr))
}

impl EdgeSyncApplyResult {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        j_bool(&mut m, "ok", true);
        j_ints(
            &mut m,
            &[
                ("chunks_inserted", self.chunks_inserted as i64),
                ("chunks_deduped", self.chunks_deduped as i64),
                ("merkle_nodes_inserted", self.merkle_nodes_inserted as i64),
                ("spans_inserted", self.spans_inserted as i64),
                ("spans_skipped", self.spans_skipped as i64),
                ("memories_inserted", self.memories_inserted as i64),
                ("memories_updated", self.memories_updated as i64),
                ("edges_inserted", self.edges_inserted as i64),
            ],
        );
        JsonValue::Object(m)
    }
}

// ── Shared JSON & Validation Helpers ─────────────────────────────────────────────────────────────

#[inline(never)]
pub(crate) fn parse_messages_arr(arr: &[JsonValue]) -> Vec<(String, String)> {
    let mut msgs = Vec::with_capacity(arr.len());
    for item in arr {
        if item.as_object().is_some() {
            msgs.push((
                j_opt_s(item, "role").unwrap_or_else(|| "user".into()),
                j_opt_s(item, "content").unwrap_or_default(),
            ));
        } else if let Some(pair) = item.as_array()
            && pair.len() == 2
        {
            msgs.push((
                pair[0].as_str().unwrap_or("user").to_string(),
                pair[1].as_str().unwrap_or("").to_string(),
            ));
        }
    }
    msgs
}

#[inline(never)]
pub(crate) fn parse_span_meta_from_json(val: &JsonValue) -> EdgeSpanMeta {
    EdgeSpanMeta {
        span_id: j_opt_s(val, "span_id"),
        parent_span_id: j_opt_s(val, "parent_span_id"),
        name: j_opt_s(val, "name"),
        kind: j_opt_s(val, "kind"),
        model: j_opt_s(val, "model"),
        tool_name: j_opt_s(val, "tool_name"),
        tool_args: j_opt_s(val, "tool_args"),
        tool_result: j_opt_s(val, "tool_result"),
        status: j_opt_s(val, "status"),
        error_message: j_opt_s(val, "error_message"),
        timestamp_ms: j_u64(val, "timestamp_ms"),
        latency_ms: j_opt_f64(val, "latency_ms"),
        input_tokens: j_u64(val, "input_tokens"),
        output_tokens: j_u64(val, "output_tokens"),
        cost_usd: j_opt_f64(val, "cost_usd"),
        output_text: j_opt_s(val, "output_text"),
        attrs: val
            .get("attrs")
            .and_then(JsonValue::as_object)
            .cloned()
            .unwrap_or_default(),
    }
}

#[inline(never)]
pub(crate) fn parse_span_from_json(val: &JsonValue) -> Result<EdgeSpan> {
    let obj = val
        .as_object()
        .ok_or_else(|| inv_arg("span must be a JSON object"))?;
    let meta = parse_span_meta_from_json(val);
    let messages = obj
        .get("messages")
        .and_then(JsonValue::as_array)
        .map(parse_messages_arr)
        .filter(|m| !m.is_empty());
    // Messages decide the link themselves: the hash is built from them.
    let prompt_head_hash = if messages.is_some() {
        None
    } else {
        j_strict_opt_str(val, "prompt_head_hash")?.filter(|s| !s.is_empty())
    };
    Ok(EdgeSpan {
        span_id: meta.span_id.unwrap_or_default(),
        trace_id: j_opt_s(val, "trace_id").unwrap_or_default(),
        parent_span_id: meta.parent_span_id,
        name: meta.name.unwrap_or_default(),
        kind: meta.kind.unwrap_or_else(|| "llm".into()),
        model: meta.model,
        tool_name: meta.tool_name,
        tool_args: meta.tool_args,
        tool_result: meta.tool_result,
        status: meta.status.unwrap_or_else(|| "ok".into()),
        error_message: meta.error_message,
        timestamp_ms: meta.timestamp_ms,
        latency_ms: meta.latency_ms,
        input_tokens: meta.input_tokens,
        output_tokens: meta.output_tokens,
        cost_usd: meta.cost_usd,
        prompt_head_hash: prompt_head_hash.map(str::to_string),
        output_text: meta.output_text,
        messages,
        attrs: meta.attrs,
    })
}

fn validate_vector(vec: &[f32]) -> Result<()> {
    if vec.is_empty() {
        return Err(inv_arg("vector must not be empty"));
    }
    if vec.iter().any(|x| !x.is_finite()) {
        return Err(inv_arg("vector contains NaN or infinite values"));
    }
    Ok(())
}

pub(crate) fn parse_hash32(hex: &str) -> Result<[u8; 32]> {
    let raw = hex_decode(hex.trim())?;
    if raw.len() != 32 {
        return Err(inv_arg("expected 64-char hex hash"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

// ── Binary Codec Primitives ──────────────────────────────────────────────────────────────────────

#[inline(never)]
fn v_enc(v: u64, out: &mut Vec<u8>) {
    varint::encode_u64(v, out);
}

#[inline(never)]
fn v_dec(data: &[u8], pos: &mut usize) -> Result<u64> {
    varint::decode_u64(data, pos)
}

#[inline(never)]
pub(crate) fn corrupt(msg: &str) -> DbError {
    DbError::Corruption(msg.to_string())
}

#[inline(never)]
pub(crate) fn too_large(msg: &str) -> DbError {
    DbError::PayloadTooLarge(msg.to_string())
}

#[inline(never)]
fn write_str(out: &mut Vec<u8>, s: &str) {
    v_enc(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

#[inline(never)]
fn write_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    if let Some(v) = s {
        out.push(1u8);
        write_str(out, v);
    } else {
        out.push(0u8);
    }
}

#[inline(never)]
fn write_bytes(out: &mut Vec<u8>, b: &[u8]) {
    v_enc(b.len() as u64, out);
    out.extend_from_slice(b);
}

#[inline(never)]
fn write_opt_hash(out: &mut Vec<u8>, h: Option<[u8; 32]>) {
    if let Some(v) = h {
        out.push(1u8);
        out.extend_from_slice(&v);
    } else {
        out.push(0u8);
    }
}

#[inline(never)]
fn write_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    if let Some(x) = v {
        out.push(1u8);
        v_enc(x as u64, out);
    } else {
        out.push(0u8);
    }
}

#[inline(never)]
fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= data.len() {
        return Err(corrupt("unexpected EOF reading u8"));
    }
    let b = data[*pos];
    *pos += 1;
    Ok(b)
}

#[inline(never)]
fn read_exact_slice<'a>(data: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(n)
        .ok_or_else(|| corrupt("offset overflow"))?;
    if end > data.len() {
        return Err(corrupt("unexpected EOF"));
    }
    let s = &data[*pos..end];
    *pos = end;
    Ok(s)
}

#[inline(never)]
fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline(never)]
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline(never)]
fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline(never)]
fn decode_tdwf_header(buf: &[u8]) -> (u64, u8, usize, u32) {
    (le_u64(buf, 4), buf[12], le_u32(buf, 13) as usize, le_u32(buf, 17))
}

#[inline(never)]
fn tdwf_crc(hdr_4_17: &[u8], payload: &[u8]) -> u32 {
    crc32c_append(crc32c(hdr_4_17), payload)
}

#[inline(never)]
fn write_u64_le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline(never)]
fn write_f32(out: &mut Vec<u8>, v: f32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline(never)]
fn write_f64(out: &mut Vec<u8>, v: f64) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline(never)]
fn write_hash(out: &mut Vec<u8>, h: &[u8; 32]) {
    out.extend_from_slice(h);
}

#[inline(never)]
fn read_u64_le(data: &[u8], pos: &mut usize) -> Result<u64> {
    let s = read_exact_slice(data, pos, 8)?;
    Ok(le_u64(s, 0))
}

#[inline(never)]
fn read_f32(data: &[u8], pos: &mut usize) -> Result<f32> {
    let s = read_exact_slice(data, pos, 4)?;
    Ok(f32::from_bits(le_u32(s, 0)))
}

#[inline(never)]
fn read_f64(data: &[u8], pos: &mut usize) -> Result<f64> {
    let s = read_exact_slice(data, pos, 8)?;
    Ok(f64::from_bits(le_u64(s, 0)))
}

#[inline(never)]
fn write_count(count: usize, out: &mut Vec<u8>) -> Result<()> {
    if count > MAX_SECTION_ITEMS {
        return Err(too_large("snapshot section count exceeds safety limit"));
    }
    v_enc(count as u64, out);
    Ok(())
}

#[inline(never)]
fn read_count(data: &[u8], pos: &mut usize) -> Result<usize> {
    let c_u64 = v_dec(data, pos)?;
    if c_u64 > MAX_SECTION_ITEMS as u64 {
        return Err(corrupt("section count exceeds safety limit"));
    }
    usize::try_from(c_u64).map_err(|_| corrupt("section count exceeds usize"))
}

#[inline(never)]
fn read_bytes(data: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    let len_u64 = v_dec(data, pos)?;
    let len = usize::try_from(len_u64).map_err(|_| corrupt("byte length exceeds usize"))?;
    Ok(read_exact_slice(data, pos, len)?.to_vec())
}

#[inline(never)]
fn read_str(data: &[u8], pos: &mut usize) -> Result<String> {
    let bytes = read_bytes(data, pos)?;
    String::from_utf8(bytes).map_err(|_| corrupt("invalid UTF-8 string in snapshot"))
}

#[inline(never)]
fn read_opt_str(data: &[u8], pos: &mut usize) -> Result<Option<String>> {
    if read_u8(data, pos)? != 0 {
        Ok(Some(read_str(data, pos)?))
    } else {
        Ok(None)
    }
}

#[inline(never)]
fn read_hash(data: &[u8], pos: &mut usize) -> Result<[u8; 32]> {
    let s = read_exact_slice(data, pos, 32)?;
    let mut h = [0u8; 32];
    h.copy_from_slice(s);
    Ok(h)
}

#[inline(never)]
fn read_opt_hash(data: &[u8], pos: &mut usize) -> Result<Option<[u8; 32]>> {
    if read_u8(data, pos)? != 0 {
        Ok(Some(read_hash(data, pos)?))
    } else {
        Ok(None)
    }
}

#[inline(never)]
fn read_opt_u32(data: &[u8], pos: &mut usize) -> Result<Option<u32>> {
    if read_u8(data, pos)? != 0 {
        Ok(Some(v_dec(data, pos)? as u32))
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

fn parse_sql_agg(name: &str) -> Option<SqlAgg> {
    if name.eq_ignore_ascii_case("COUNT") {
        Some(SqlAgg::Count)
    } else if name.eq_ignore_ascii_case("SUM") {
        Some(SqlAgg::Sum)
    } else if name.eq_ignore_ascii_case("AVG") {
        Some(SqlAgg::Avg)
    } else if name.eq_ignore_ascii_case("MIN") {
        Some(SqlAgg::Min)
    } else if name.eq_ignore_ascii_case("MAX") {
        Some(SqlAgg::Max)
    } else {
        None
    }
}

fn parse_order_agg(order_col: &str) -> Option<SqlSelectItem> {
    let open = order_col.find('(')?;
    let inner = order_col.strip_suffix(')')?;
    let agg = parse_sql_agg(&order_col[..open])?;
    let arg = inner.get(open + 1..)?;
    if arg.is_empty() {
        return None;
    }
    Some(SqlSelectItem {
        expr: arg.to_string(),
        agg: Some(agg),
        alias: None,
        raw_label: order_col.to_string(),
    })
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

/// Limit for the text and attribute values that one query keeps.
const MAX_SQL_TEXT_BYTES: usize = 128 * 1024 * 1024;

enum SqlRow<'a> {
    Span(&'a InternalSpan),
    Memory(&'a InternalMemory),
    Vector(&'a InternalVectorDoc),
    /// Tables without stored text: all columns.
    Values(BTreeMap<String, JsonValue>),
}

#[inline(never)]
fn sql_text_too_large() -> DbError {
    too_large("edge SQL query keeps more than 128 MiB of text; add LIMIT or select fewer columns")
}

/// The fields of a stored JSON object, or none if the text is not one.
#[inline(never)]
fn parse_attrs(json: &str) -> BTreeMap<String, JsonValue> {
    match json::parse(json) {
        Ok(JsonValue::Object(fields)) => fields,
        _ => BTreeMap::new(),
    }
}

/// Refuse stored JSON whose decoded values would take more than `limit` bytes, at the rates of
/// [`charge_sql_text`]. Works on the text, because compact JSON can need many times its size.
#[inline(never)]
fn check_decoded_json_size(json: &str, limit: usize) -> Result<()> {
    let mut size = json.len();
    let mut in_string = false;
    let mut bytes = json.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'"' => in_string = !in_string,
            b'\\' => {
                bytes.next();
            }
            _ if in_string => {}
            b'{' => size += 320,
            b':' => size += 48,
            b'[' | b',' => size += 24,
            _ => {}
        }
        // Checked for each byte, so the sum cannot overflow.
        if size > limit {
            return Err(sql_text_too_large());
        }
    }
    Ok(())
}

#[inline(never)]
fn charge_sql_text(budget: &mut usize, cell: &JsonValue) -> Result<()> {
    // Nested values cost far more in memory than as text: a slot for each element, and a tree node
    // for each object.
    let len = match cell {
        JsonValue::String(s) => s.len(),
        JsonValue::Array(items) => {
            for item in items {
                charge_sql_text(budget, item)?;
            }
            items.len() * 24
        }
        JsonValue::Object(fields) => {
            let mut keys = 320;
            for (key, value) in fields {
                charge_sql_text(budget, value)?;
                keys += key.len() + 48;
            }
            keys
        }
        _ => return Ok(()),
    };
    *budget = budget.checked_sub(len).ok_or_else(sql_text_too_large)?;
    Ok(())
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
    let cols: &[&str] = match table.to_ascii_lowercase().as_str() {
        "spans" => &[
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
        "memories" => &[
            "id",
            "user_id",
            "content",
            "valid_from_ms",
            "valid_until_ms",
            "importance",
            "active",
        ],
        "vectors" => &["id", "namespace", "dim", "norm", "text"],
        "sensors" => &[
            "episode_id",
            "timestamp_ms",
            "modality",
            "dim",
            "mean",
            "min_val",
            "max_val",
        ],
        "kv_cache" => &[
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
        "agent_loops" => &["trace_id", "step_signature", "repeat_count", "start_index"],
        "dedup_stats" => &[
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
        _ => &[],
    };
    let mut out = Vec::with_capacity(cols.len());
    for &c in cols {
        out.push(c.to_string());
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
enum SqlTok {
    Ident(String),
    Str(String),
    Num(String),
    Sym(&'static str),
}

#[inline(never)]
fn tokenize_sql(sql: &str) -> Result<Vec<SqlTok>> {
    let mut toks = Vec::new();
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b';' {
            i += 1;
            continue;
        }
        if b == b'\'' {
            i += 1;
            let mut s = String::new();
            let mut seg = i;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    s.push_str(&sql[seg..i]);
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        s.push('\'');
                        i += 2;
                        seg = i;
                    } else {
                        closed = true;
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if !closed {
                return Err(qparse("unterminated string literal in SQL"));
            }
            toks.push(SqlTok::Str(s));
            continue;
        }
        if b.is_ascii_digit()
            || (b == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit())
        {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            toks.push(SqlTok::Num(sql[start..i].to_string()));
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            toks.push(SqlTok::Ident(sql[start..i].to_string()));
            continue;
        }
        if i + 1 < bytes.len() {
            let two = match (b, bytes[i + 1]) {
                (b'!', b'=') => Some("!="),
                (b'<', b'>') => Some("<>"),
                (b'<', b'=') => Some("<="),
                (b'>', b'=') => Some(">="),
                _ => None,
            };
            if let Some(sym) = two {
                toks.push(SqlTok::Sym(sym));
                i += 2;
                continue;
            }
        }
        let one = match b {
            b'*' => Some("*"),
            b',' => Some(","),
            b'(' => Some("("),
            b')' => Some(")"),
            b'=' => Some("="),
            b'<' => Some("<"),
            b'>' => Some(">"),
            _ => None,
        };
        if let Some(sym) = one {
            toks.push(SqlTok::Sym(sym));
            i += 1;
            continue;
        }
        return Err(qparse("unexpected character in SQL"));
    }
    Ok(toks)
}

#[inline(never)]
fn eat_kw(toks: &[SqlTok], p: &mut usize, kw: &str) -> bool {
    if matches!(toks.get(*p), Some(SqlTok::Ident(s)) if s.eq_ignore_ascii_case(kw)) {
        *p += 1;
        true
    } else {
        false
    }
}

#[inline(never)]
fn eat_sym(toks: &[SqlTok], p: &mut usize, sym: &str) -> bool {
    if matches!(toks.get(*p), Some(SqlTok::Sym(s)) if *s == sym) {
        *p += 1;
        true
    } else {
        false
    }
}

#[inline(never)]
fn expect_ident(toks: &[SqlTok], p: &mut usize, msg: &str) -> Result<String> {
    match toks.get(*p) {
        Some(SqlTok::Ident(s)) => {
            *p += 1;
            Ok(s.clone())
        }
        _ => Err(qparse(msg)),
    }
}

#[inline(never)]
fn parse_agg_tail(toks: &[SqlTok], p: &mut usize, fn_name: &str) -> Result<(String, String)> {
    let arg = if eat_sym(toks, p, "*") {
        "*".to_string()
    } else {
        expect_ident(toks, p, "expected '*' or column name inside aggregate")?
    };
    if !eat_sym(toks, p, ")") {
        return Err(qparse("expected ')' after aggregate argument"));
    }
    let mut lbl = fn_name.to_ascii_uppercase();
    lbl.push('(');
    lbl.push_str(&arg);
    lbl.push(')');
    Ok((arg, lbl))
}

#[inline(never)]
fn parse_edge_sql(sql: &str) -> Result<ParsedSql> {
    let toks = tokenize_sql(sql)?;
    let mut p = 0usize;
    if !eat_kw(&toks, &mut p, "SELECT") {
        return Err(qparse("SQL query must start with SELECT"));
    }

    let mut select_star = false;
    let mut select_items = Vec::new();
    if eat_sym(&toks, &mut p, "*") {
        select_star = true;
    } else {
        loop {
            let ident = expect_ident(&toks, &mut p, "expected column or aggregate in SELECT list")?;
            let (expr, agg, raw_label) = if eat_sym(&toks, &mut p, "(") {
                let agg_fn =
                    parse_sql_agg(&ident).ok_or_else(|| qparse("unsupported aggregate function"))?;
                let (arg, lbl) = parse_agg_tail(&toks, &mut p, &ident)?;
                (arg, Some(agg_fn), lbl)
            } else {
                (ident.clone(), None, ident)
            };

            let alias = if eat_kw(&toks, &mut p, "AS") {
                Some(expect_ident(&toks, &mut p, "expected alias after AS")?)
            } else {
                None
            };

            select_items.push(SqlSelectItem {
                expr,
                agg,
                alias,
                raw_label,
            });
            if !eat_sym(&toks, &mut p, ",") {
                break;
            }
        }
    }

    if !eat_kw(&toks, &mut p, "FROM") {
        return Err(qparse("expected FROM clause"));
    }
    let table = expect_ident(&toks, &mut p, "expected table name after FROM")?;

    let mut where_clauses = Vec::new();
    if eat_kw(&toks, &mut p, "WHERE") {
        loop {
            let col = expect_ident(&toks, &mut p, "expected column name in WHERE predicate")?;
            let (op, val) = if eat_kw(&toks, &mut p, "IS") {
                if eat_kw(&toks, &mut p, "NOT") {
                    if !eat_kw(&toks, &mut p, "NULL") {
                        return Err(qparse("expected NULL after IS NOT"));
                    }
                    (SqlCmpOp::IsNotNull, JsonValue::Null)
                } else if eat_kw(&toks, &mut p, "NULL") {
                    (SqlCmpOp::IsNull, JsonValue::Null)
                } else {
                    return Err(qparse("expected NULL or NOT NULL after IS"));
                }
            } else {
                let cmp = if eat_kw(&toks, &mut p, "LIKE") {
                    SqlCmpOp::Like
                } else {
                    match toks.get(p) {
                        Some(SqlTok::Sym(s)) => {
                            p += 1;
                            match *s {
                                "=" => SqlCmpOp::Eq,
                                "!=" | "<>" => SqlCmpOp::Ne,
                                "<" => SqlCmpOp::Lt,
                                "<=" => SqlCmpOp::Le,
                                ">" => SqlCmpOp::Gt,
                                ">=" => SqlCmpOp::Ge,
                                _ => return Err(qparse("unsupported comparison operator")),
                            }
                        }
                        _ => return Err(qparse("expected comparison operator in WHERE")),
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
                            JsonValue::Float(
                                crate::codec::float::parse_f64(n)
                                    .ok_or_else(|| qparse("invalid float literal"))?,
                            )
                        } else {
                            JsonValue::Int(
                                n.parse::<i64>().map_err(|_| qparse("invalid int literal"))?,
                            )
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
                    _ => return Err(qparse("expected literal value in WHERE clause")),
                };
                (cmp, lit)
            };
            where_clauses.push(SqlPred { col, op, val });
            if !eat_kw(&toks, &mut p, "AND") {
                break;
            }
        }
    }

    let mut group_by = Vec::new();
    if eat_kw(&toks, &mut p, "GROUP") {
        if !eat_kw(&toks, &mut p, "BY") {
            return Err(qparse("expected BY after GROUP"));
        }
        loop {
            group_by.push(expect_ident(&toks, &mut p, "expected column in GROUP BY")?);
            if !eat_sym(&toks, &mut p, ",") {
                break;
            }
        }
    }

    let mut order_by = None;
    if eat_kw(&toks, &mut p, "ORDER") {
        if !eat_kw(&toks, &mut p, "BY") {
            return Err(qparse("expected BY after ORDER"));
        }
        let c = expect_ident(&toks, &mut p, "expected column in ORDER BY")?;
        let col = if eat_sym(&toks, &mut p, "(") {
            parse_agg_tail(&toks, &mut p, &c)?.1
        } else {
            c
        };
        let desc = if eat_kw(&toks, &mut p, "DESC") {
            true
        } else {
            let _ = eat_kw(&toks, &mut p, "ASC");
            false
        };
        order_by = Some((col, desc));
    }

    let mut limit = None;
    if eat_kw(&toks, &mut p, "LIMIT") {
        match toks.get(p) {
            Some(SqlTok::Num(n)) => {
                p += 1;
                limit = Some(n.parse::<usize>().map_err(|_| qparse("invalid LIMIT"))?);
            }
            _ => return Err(qparse("expected integer after LIMIT")),
        }
    }

    if p < toks.len() {
        return Err(qparse("unexpected trailing SQL token"));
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

fn eval_sql_pred(val: &JsonValue, pred: &SqlPred) -> bool {
    let cmp = || {
        if matches!(val, JsonValue::Bool(_))
            && let Some((a, b)) = crate::codec::json::bool_as_number(val, &pred.val)
        {
            cmp_json_values(&a, &b)
        } else {
            cmp_json_values(val, &pred.val)
        }
    };
    match pred.op {
        SqlCmpOp::IsNull => matches!(val, JsonValue::Null),
        SqlCmpOp::IsNotNull => !matches!(val, JsonValue::Null),
        SqlCmpOp::Like => {
            let (Some(hay), Some(pat)) = (val.as_str(), pred.val.as_str()) else {
                return false;
            };
            sql_like_match(hay, pat)
        }
        SqlCmpOp::Eq => cmp() == std::cmp::Ordering::Equal,
        SqlCmpOp::Ne => cmp() != std::cmp::Ordering::Equal,
        SqlCmpOp::Lt => !matches!(val, JsonValue::Null) && cmp() == std::cmp::Ordering::Less,
        SqlCmpOp::Le => !matches!(val, JsonValue::Null) && cmp() != std::cmp::Ordering::Greater,
        SqlCmpOp::Gt => !matches!(val, JsonValue::Null) && cmp() == std::cmp::Ordering::Greater,
        SqlCmpOp::Ge => !matches!(val, JsonValue::Null) && cmp() != std::cmp::Ordering::Less,
    }
}

fn sql_like_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        // `%` is tested before equality: a literal `%` in the text must not consume the wildcard.
        if pi < p.len() && p[pi] == '%' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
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

fn eval_select_agg(
    filtered: &[Vec<JsonValue>],
    idxs: &[usize],
    item: &SqlSelectItem,
    col: usize,
) -> JsonValue {
    match item.agg {
        None => idxs
            .first()
            .and_then(|&i| filtered[i].get(col))
            .cloned()
            .unwrap_or(JsonValue::Null),
        Some(SqlAgg::Count) => {
            if item.expr == "*" {
                JsonValue::Int(idxs.len() as i64)
            } else {
                let c = idxs
                    .iter()
                    .filter(|&&i| !matches!(filtered[i].get(col), None | Some(JsonValue::Null)))
                    .count();
                JsonValue::Int(c as i64)
            }
        }
        Some(SqlAgg::Sum) => {
            let mut sum = 0.0f64;
            let mut has_val = false;
            for &i in idxs {
                if let Some(v) = filtered[i].get(col).and_then(JsonValue::as_f64) {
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
            for &i in idxs {
                if let Some(v) = filtered[i].get(col).and_then(JsonValue::as_f64) {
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
        Some(SqlAgg::Min) => idxs
            .iter()
            .filter_map(|&i| filtered[i].get(col))
            .filter(|v| !matches!(v, JsonValue::Null))
            .min_by(|a, b| cmp_json_values(a, b))
            .cloned()
            .unwrap_or(JsonValue::Null),
        Some(SqlAgg::Max) => idxs
            .iter()
            .filter_map(|&i| filtered[i].get(col))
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
    fn decoded_json_size_is_known_before_decoding() {
        let list = format!(r#"{{"o":[{}]}}"#, vec![r#"{"a":1}"#; 1_000].join(","));
        for text in ["null", "7", r#""plain""#, "[1,2,3]", r#"{"a":{"b":[[],{}]},"c":"d"}"#, &list] {
            let mut budget = usize::MAX;
            charge_sql_text(&mut budget, &json::parse(text).unwrap()).unwrap();
            let charged = usize::MAX - budget;
            // Never less than the decoded value is charged, and at most its text more.
            assert!(check_decoded_json_size(text, charged + text.len() + 48).is_ok(), "{text}");
            assert!(charged == 0 || check_decoded_json_size(text, charged - 1).is_err(), "{text}");
        }
        // Inside a string these bytes are text.
        let quoted = r#"["{[:,\"{[:,\\"]"#;
        assert!(check_decoded_json_size(quoted, quoted.len() + 24).is_ok());
        assert!(check_decoded_json_size(quoted, quoted.len() + 23).is_err());
    }

    /// A level-1 passphrase snapshot decrypts with the reader steps of the release before the
    /// KDF block: version 1 and flags 0 are required, the 32-byte header is the additional
    /// data and the ciphertext starts at byte 32. This covers the encrypted envelope only; the
    /// inner `TEDG` snapshot is parsed with the current reader.
    #[test]
    fn edge_level1_passphrase_snapshot_opens_with_previous_release_envelope_reader() {
        let salt = [0x42u8; 16];
        let mut db = TrajectEdgeDb::new();
        let blob = db.put_blob(b"level-one-envelope").unwrap();
        db.set_encryption_passphrase("strong-passphrase", &salt).unwrap();
        let bytes = db.to_bytes().unwrap();

        assert_eq!(&bytes[0..4], &EDGE_ENCRYPTED_MAGIC);
        assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), EDGE_ENCRYPTED_VERSION);
        assert_eq!(u16::from_le_bytes([bytes[6], bytes[7]]), 0, "previous readers require flags 0");
        let key = xchacha20::derive_edge_key_from_passphrase(
            b"strong-passphrase",
            &salt,
            xchacha20::DEFAULT_KDF_ROUNDS,
        );
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&bytes[8..32]);
        let inner = xchacha20::xchacha20_poly1305_decrypt(
            &key,
            &nonce,
            &bytes[0..EDGE_ENCRYPTED_HEADER_BYTES],
            &bytes[EDGE_ENCRYPTED_HEADER_BYTES..],
        )
        .expect("the previous release's envelope reader must decrypt a level-1 snapshot");
        let reopened = TrajectEdgeDb::from_plaintext_bytes_inner(&inner, true).unwrap();
        assert_eq!(reopened.get_blob(&blob).unwrap(), b"level-one-envelope");
    }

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
            ).unwrap();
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
        let cliff_res = db.ingest_messages("trace-local-1", &busted, EdgeSpanMeta::default()).unwrap();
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
        let h1 = db.put_blob(&doc).unwrap();
        assert_eq!(db.get_blob(&h1).unwrap(), doc);

        // Prepend 73 bytes (shifts every single byte offset!) -> FastCDC MUST still dedup >80% of chunks!
        let mut shifted = b"INSERTED_HEADER_THAT_SHIFTS_ALL_OFFSETS_BY_73_BYTES_FOR_FASTCDC_TEST!!!\n".to_vec();
        shifted.extend_from_slice(&doc);
        let h2 = db.put_blob(&shifted).unwrap();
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
        db.invalidate_memory("m1", 2000).unwrap();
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
        db.add_memory_edge("m2", "supersedes", "m1").unwrap();
        db.add_memory_edge("m2", "same_user_pref", "m3").unwrap();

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
            db.match_trajectory("llm -> tool:motor_move").unwrap(),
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
            db.ingest_sensor_frame("ep-drone-1", step + 1, "imu_16ch", vals).unwrap();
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
                ).unwrap()
                .head_hash;
        }

        // 2. FastCDC shifted documents & repeated tool outputs
        let mut big_doc = Vec::new();
        let mut rng = 0xCAFE_BABEu64;
        for i in 0..512 {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            big_doc.extend_from_slice(format!("entry-{i:04}:{rng:016x}\n").as_bytes());
        }
        let h_doc1 = db.put_blob(&big_doc).unwrap();
        let mut shifted_doc = b"PREPEND_42_BYTES_SHIFTING_EVERY_OFFSET!!\n".to_vec();
        shifted_doc.extend_from_slice(&big_doc);
        let h_doc2 = db.put_blob(&shifted_doc).unwrap();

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
            db.ingest_sensor_frame("ep-uni", step + 1, "joint_pos", s).unwrap();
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
            let dir = std::env::temp_dir()
                .join(format!("trajectdb_edge_test_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).expect("create snapshot test directory");
            let tmp = dir.join("snapshot.tedge");
            let written = db.save_file(&tmp).unwrap();
            assert!(written > 14);
            let loaded = TrajectEdgeDb::open_file(&tmp).unwrap();
            fs::remove_dir_all(dir).expect("remove snapshot and lock file");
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
        db.ingest_sensor_frame("ep-1", 1, "imu", vec![1.0, 2.0, 3.0]).unwrap();
        db.ingest_sensor_frame("ep-1", 2, "imu", vec![1.0, 2.01, 3.0]).unwrap();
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
        db2.ingest_sensor_frame("ep-a", 1, "imu", vec![0.1, 0.2]).unwrap();
        db2.ingest_sensor_frame("ep-b", 2, "imu", vec![9.0, 8.0]).unwrap();
        db2.ingest_sensor_frame("ep-b", 3, "imu", vec![9.0, 8.1]).unwrap();
        db2.ingest_sensor_frame("ep-a", 4, "imu", vec![0.1, 0.25]).unwrap();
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
        v_enc(u64::MAX, &mut crafted);
        let mut pos = 0usize;
        assert!(read_bytes(&crafted, &mut pos).is_err());

        // 2. decode_sensor_values keyframe with dim overflow must return Err, never OOM!
        assert!(decode_sensor_values(true, usize::MAX / 2, &[], None).is_err());

        // 3. decode_sensor_values delta with run == 0 or wrapping run must return Err!
        let mut rle_zero = vec![0u8];
        v_enc(0, &mut rle_zero);
        assert!(decode_sensor_values(false, 4, &rle_zero, Some(&[1.0; 4])).is_err());

        let mut rle_wrap = vec![0u8];
        v_enc(1, &mut rle_wrap);
        rle_wrap.push(0u8);
        v_enc(u64::MAX, &mut rle_wrap);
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
        ).unwrap();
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
        ).unwrap();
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
        let blob_h = src.put_blob(b"calibration-table-v1-exact-bytes").unwrap();
        let _blob_dup = src.put_blob(b"calibration-table-v1-exact-bytes").unwrap();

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
        src.invalidate_memory("m1", 2500).unwrap();
        src.add_memory_edge("m2", "relates_to", "m1").unwrap();
        src.ingest_sensor_frame("ep-1", 3000, "imu", vec![0.1, 0.2, 9.81, 0.0]).unwrap();

        let wal_bytes = src.export_wal_bytes().unwrap();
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
        assert!(src.export_wal_bytes().unwrap().is_empty());
        assert_eq!(src.wal_stats().frames_since_checkpoint, 0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_checkpoint_after_wal_append_error_uses_writer_position() {
        let dir = std::env::temp_dir().join(format!("edge_wal_cursor_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("create WAL test directory");
        let path = dir.join("cursor.tedge");
        let wal = TrajectEdgeDb::wal_path_for(&path);
        let mut db = TrajectEdgeDb::open_persistent_encrypted(&path, [1; 32]).expect("open");
        let first = db.put_blob(b"first").expect("put first");
        let written = fs::metadata(&wal).expect("WAL").len();
        assert!(written > 0);
        assert_eq!(db.wal_stats().bytes_since_checkpoint, written);

        // Reproduce the byte accounting after write_all advanced the descriptor but
        // sync_data failed before the append counters were updated.
        db.wal_bytes_since_checkpoint = 0;
        db.wal_last_error = Some("simulated sync failure".into());
        let report = db.checkpoint().expect("checkpoint after append failure");
        assert_eq!(report.wal_bytes_cleared, written);
        assert_eq!(fs::metadata(&wal).expect("cleared WAL").len(), 0);
        assert!(db.wal_stats().last_error.is_none());

        db.set_wal_checkpoint_threshold(1);
        let second = db.put_blob(b"second").expect("put second");
        assert_eq!(db.wal_stats().total_checkpoints, 2);
        db.rotate_encryption_key([2; 32]).expect("rotate after recovery");
        drop(db);
        let reopened = TrajectEdgeDb::open_persistent_encrypted(&path, [2; 32]).expect("reopen");
        assert_eq!(reopened.get_blob(&first).expect("first blob"), b"first");
        assert_eq!(reopened.get_blob(&second).expect("second blob"), b"second");
        drop(reopened);
        fs::remove_dir_all(dir).expect("remove WAL test directory");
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
                    .ingest_messages("tr-persist", &convo, EdgeSpanMeta::default()).unwrap()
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
            reopened.put_blob(&entropy).unwrap();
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
                ).unwrap()
                .head_hash;
        }
        edge.remember("mem-1", "alice", "Alice prefers Rust", None, 1000, 0.8)
            .unwrap();
        edge.remember("mem-2", "alice", "Alice works on robotics", None, 1100, 0.9)
            .unwrap();
        edge.add_memory_edge("mem-1", "paired_with", "mem-2").unwrap();

        // Initial full sync (edge -> remote)
        let r_manifest_0 = remote.sync_manifest();
        let delta_0 = edge.build_sync_page(&r_manifest_0, 0);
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
            ).unwrap()
            .head_hash;
        edge.invalidate_memory("mem-1", 26_000).unwrap();

        let r_manifest_1 = remote.sync_manifest();
        let delta_1 = edge.build_sync_page(&r_manifest_1, 0);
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

    #[test]
    fn camera_modality_forms_agree() {
        for (text, camera_id, want) in
            [("camera", 0, 0), (" Camera ", 7, 7), ("camera:3", 7, 3), ("camera_3", 7, 3), ("cam4", 7, 4)]
        {
            assert_eq!(
                parse_frame_modality(text, camera_id).unwrap(),
                FrameModality::Camera(want),
                "{text}"
            );
        }
        for text in ["camera:x", "camera:300", "camera:", "camerax"] {
            let err = parse_frame_modality(text, 7).unwrap_err();
            assert!(matches!(err, DbError::InvalidArgument(_)), "{text}: {err}");
        }
    }

    fn db_with_compaction_turns(count: usize) -> (TrajectEdgeDb, Vec<String>) {
        let mut db = TrajectEdgeDb::new();
        db.enable_wal(true);
        let mut head = None;
        let mut turns = Vec::new();
        for i in 0..count {
            let hash = db
                .record_compaction_turn("t", "default", head, "user", &format!("turn {i}"), None)
                .unwrap();
            head = Some(hash);
            turns.push(hex_encode(&hash));
        }
        (db, turns)
    }

    /// Request for an edge over one turn; `seq` is empty or `"compaction_seq":N,`.
    fn compaction_edge_request(turn: &str, summary: &str, seq: &str) -> String {
        format!(
            r#"{{"kind":"edge","trace_id":"t",{seq}"compacted_turn_hashes":["{turn}"],"summary_content":"{summary}"}}"#
        )
    }

    fn compaction_edge_seqs(db: &TrajectEdgeDb) -> Vec<(u32, [u8; 32])> {
        db.compaction_ledger
            .edges_for_trace("t", "default")
            .unwrap()
            .iter()
            .map(|e| (e.compaction_seq, e.edge_id))
            .collect()
    }

    #[test]
    fn default_compaction_seq_follows_the_highest_number() {
        for (explicit, want) in [(&[2][..], 3), (&[1, 3][..], 4)] {
            let (mut db, turns) = db_with_compaction_turns(3);
            for (i, seq) in explicit.iter().enumerate() {
                db.record_compaction_json(&compaction_edge_request(
                    &turns[i],
                    &format!("s {i}"),
                    &format!(r#""compaction_seq":{seq},"#),
                ))
                .unwrap();
            }
            let request = compaction_edge_request(&turns[2], "s last", "");
            let reply = json::parse(&db.record_compaction_json(&request).unwrap()).unwrap();
            assert_eq!(reply.get("compaction_seq").and_then(JsonValue::as_i64), Some(want));
            let mut copy = TrajectEdgeDb::new();
            copy.apply_wal_bytes(&db.export_wal_bytes().unwrap()).unwrap();
            assert_eq!(compaction_edge_seqs(&copy), compaction_edge_seqs(&db));
        }

        // The highest number leaves none for a default.
        let (mut db, turns) = db_with_compaction_turns(2);
        let seq = format!(r#""compaction_seq":{},"#, u32::MAX);
        db.record_compaction_json(&compaction_edge_request(&turns[0], "s one", &seq)).unwrap();
        let before = db.wal_stats().bytes_since_checkpoint;
        let err = db
            .record_compaction_json(&compaction_edge_request(&turns[1], "s two", ""))
            .unwrap_err();
        assert!(err.to_string().contains("compaction_seq is exhausted"), "{err}");
        assert_eq!(db.wal_stats().bytes_since_checkpoint, before);
    }

    #[test]
    fn old_summary_frame_without_seq_replays_with_its_original_number() {
        let (mut db, turns) = db_with_compaction_turns(3);
        db.record_compaction_json(&compaction_edge_request(&turns[0], "s one", r#""compaction_seq":3,"#))
            .unwrap();
        // Frames as earlier versions wrote them: the raw request, without the resolved number.
        for (turn, summary, seq) in
            [(&turns[1], "s two", ""), (&turns[2], "s three", r#""compaction_seq":4,"#)]
        {
            let request = compaction_edge_request(turn, summary, seq);
            db.append_wal_frame(WAL_OP_COMPACTION_SUMMARY, request.as_bytes()).unwrap();
        }
        let mut copy = TrajectEdgeDb::new();
        copy.apply_wal_bytes(&db.export_wal_bytes().unwrap()).unwrap();
        let seqs: Vec<u32> = compaction_edge_seqs(&copy).iter().map(|(seq, _)| *seq).collect();
        assert_eq!(seqs, [2, 3, 4]);
    }

    #[test]
    fn wide_vector_survives_wal_replay() {
        let mut db = TrajectEdgeDb::new();
        db.enable_wal(true);
        db.upsert_vector("a", "", &[2e38, -2e38], None, BTreeMap::new()).unwrap();
        let mut copy = TrajectEdgeDb::new();
        copy.apply_wal_bytes(&db.export_wal_bytes().unwrap()).unwrap();
        copy.upsert_vector("b", "", &[1.0, 0.0], None, BTreeMap::new()).unwrap();
        let hits = copy.search_vectors(&[1.0, -1.0], None, 1);
        assert_eq!(hits[0].id, "a");
        assert!(hits[0].score > 0.99999, "{}", hits[0].score);
    }

    #[test]
    fn rewriting_a_wide_vector_repairs_an_old_pool_entry() {
        let wide = [2e38f32, -2e38];
        let query = [1.0f32, -1.0];
        let mut db = TrajectEdgeDb::new();
        db.upsert_vector("a", "", &wide, None, BTreeMap::new()).unwrap();
        for i in 0..70 {
            db.upsert_vector(&format!("w{i:02}"), "", &wide, None, BTreeMap::new()).unwrap();
        }
        db.upsert_vector("b", "", &[1.0, 0.0], None, BTreeMap::new()).unwrap();
        // The entry as earlier versions stored it.
        let entry = db.vector_pool.vectors.get_mut(&hash_f32_slice(&wide)).unwrap();
        entry.scale = f32::INFINITY;
        entry.sq8 = vec![0, 0];
        entry.rabitq4 = RabitQ4Code::default();
        let mut db = TrajectEdgeDb::from_bytes(&db.to_bytes().unwrap()).unwrap();

        // Unusable entries are left out and take no slot of the approximate first pass.
        for hits in [db.search_vectors(&query, None, 100), db.search_vectors_rabitq4(&query, None, 1)] {
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].id, "b");
            assert!((hits[0].score - std::f64::consts::FRAC_1_SQRT_2).abs() < 1e-3);
        }
        for metric in [EdgeDistanceMetric::Dot, EdgeDistanceMetric::L2] {
            assert_eq!(db.search_vectors_with_metric(&query, None, 100, metric).len(), 1);
        }

        // A repair counts references and bytes as any repeated vector does.
        let rewrite = |db: &mut TrajectEdgeDb, id: &str, vector: &[f32]| {
            let pool = |db: &TrajectEdgeDb| {
                let entry = &db.vector_pool.vectors[&hash_f32_slice(vector)];
                (entry.ref_count, db.vector_pool.total_refs, db.vector_pool.logical_bytes)
            };
            let before = pool(db);
            db.upsert_vector(id, "", vector, None, BTreeMap::new()).unwrap();
            let after = pool(db);
            (after.0 - before.0, after.1 - before.1, after.2 - before.2)
        };
        let stored_bytes = db.vector_pool.stored_bytes;
        let repaired = rewrite(&mut db, "a", &wide);
        assert_eq!(repaired, rewrite(&mut db, "b", &[1.0, 0.0]));
        assert_eq!(db.vector_pool.stored_bytes, stored_bytes);
        let hits = db.search_vectors(&query, None, 100);
        assert_eq!(hits.len(), 72);
        assert_eq!((hits[0].id.as_str(), hits[71].id.as_str()), ("a", "b"));
        assert!(hits[0].score > 0.99999, "{}", hits[0].score);
        assert_eq!(db.search_vectors_rabitq4(&query, None, 1)[0].id, "a");
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    type DirSyncProbe = Box<dyn FnOnce(&Path) -> std::io::Result<()>>;

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    thread_local! {
        pub(super) static AFTER_SNAPSHOT_DIR_SYNC: std::cell::Cell<Option<DirSyncProbe>> =
            const { std::cell::Cell::new(None) };
        // WAL truncations that finish_checkpoint completed and synced on this thread.
        pub(super) static WAL_RESETS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    fn fail_next_snapshot_sync() {
        AFTER_SNAPSHOT_DIR_SYNC.set(Some(Box::new(|_: &Path| {
            Err(std::io::Error::other("injected directory sync failure"))
        })));
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    type SnapshotSyncLog = std::rc::Rc<std::cell::RefCell<Vec<(u64, u32)>>>;

    // Log (WAL length, WAL truncations so far) at every snapshot directory sync until cleared.
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    fn record_snapshot_syncs(wal: PathBuf, log: SnapshotSyncLog) {
        AFTER_SNAPSHOT_DIR_SYNC.set(Some(Box::new(move |_: &Path| {
            let entry = (fs::metadata(&wal)?.len(), WAL_RESETS.get());
            log.borrow_mut().push(entry);
            record_snapshot_syncs(wal, log);
            Ok(())
        })));
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    #[test]
    fn test_checkpoint_syncs_snapshot_parent_between_rename_and_wal_truncate() -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        struct RemoveSnapshot<'a>(&'a Path);
        impl Drop for RemoveSnapshot<'_> {
            fn drop(&mut self) {
                let _ = fs::remove_file(self.0);
                let mut lock = self.0.as_os_str().to_os_string();
                lock.push(".lock");
                let _ = fs::remove_file(lock);
            }
        }

        let name = format!(
            "trajectdb_edge_sync_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(&name);
        fs::create_dir(&dir)?;
        let bare = PathBuf::from(format!("{name}.tedge"));
        for (snapshot, expected_parent, encrypted) in [
            (dir.join("agent.tedge"), dir.clone(), false),
            (bare, PathBuf::from("."), true),
        ] {
            let wal = if encrypted {
                dir.join("separate.wal")
            } else {
                TrajectEdgeDb::wal_path_for(&snapshot)
            };
            let open = || {
                if encrypted {
                    TrajectEdgeDb::open_with_wal_encrypted(&snapshot, &wal, [0x42; 32])
                } else {
                    TrajectEdgeDb::open_persistent(&snapshot)
                }
            };
            // Reserve the bare name without changing the working directory of other tests.
            fs::File::create_new(&snapshot)?;
            let _cleanup = RemoveSnapshot(&snapshot);
            AFTER_SNAPSHOT_DIR_SYNC.set(Some(Box::new(|_: &Path| Ok(()))));
            let mut db = open()?;
            assert!(AFTER_SNAPSHOT_DIR_SYNC.take().is_none(), "missing sync on create");

            db.put_blob(b"first")?;
            let old_inode = fs::metadata(&snapshot)?.ino();
            let frames = fs::read(&wal)?;
            assert!(!frames.is_empty());
            let snap_path = snapshot.clone();
            let wal_path = wal.clone();
            let expected_parent = fs::canonicalize(&expected_parent)?;
            AFTER_SNAPSHOT_DIR_SYNC.set(Some(Box::new(move |parent: &Path| {
                assert_eq!(parent, expected_parent.as_path());
                // At sync completion the new inode must be installed, but O_TRUNC must not have run.
                assert_ne!(fs::metadata(snap_path)?.ino(), old_inode);
                assert_eq!(fs::read(wal_path)?, frames);
                Ok(())
            })));
            assert_eq!(db.checkpoint()?.wal_frames_cleared, 1);
            assert!(AFTER_SNAPSHOT_DIR_SYNC.take().is_none(), "missing directory sync");
            assert_eq!(fs::metadata(&wal)?.len(), 0);

            let hash = db.put_blob(b"second")?;
            let frames = fs::read(&wal)?;
            assert!(!frames.is_empty());
            let epoch = db.wal_encryption_epoch;
            // Even repeated failures must leave the original WAL readable on reopen.
            for _ in 0..2 {
                fail_next_snapshot_sync();
                assert!(matches!(db.checkpoint(), Err(DbError::Io(_))));
                assert_eq!(db.checkpoint_wal_seq, db.wal_seq);
                assert_eq!(db.wal_encryption_epoch, epoch + u64::from(encrypted));
                assert_eq!(fs::read(&wal)?, frames);
            }
            drop(db);

            // The rename is visible even on error. Reopen must not discard the WAL either.
            fail_next_snapshot_sync();
            assert!(matches!(open(), Err(DbError::Io(_))));
            assert_eq!(fs::read(&wal)?, frames);
            let mut recovered = open()?;
            assert_eq!(recovered.get_blob(&hash)?, b"second");
            assert_eq!(fs::metadata(&wal)?.len(), 0);

            // put_blob records, but cannot return, an auto-checkpoint error. The next
            // append must finish that checkpoint and write a live frame in its epoch.
            recovered.set_wal_checkpoint_threshold(1);
            fail_next_snapshot_sync();
            let before = recovered.put_blob(b"auto-checkpoint")?;
            assert!(recovered.wal_stats().last_error.is_some());
            recovered.set_wal_checkpoint_threshold(0);
            let frames = fs::read(&wal)?;
            assert!(!frames.is_empty());
            let wal_path = wal.clone();
            AFTER_SNAPSHOT_DIR_SYNC.set(Some(Box::new(move |_: &Path| {
                assert_eq!(fs::read(wal_path)?, frames);
                Ok(())
            })));
            let after = recovered.put_blob(b"after failed auto-checkpoint")?;
            assert!(AFTER_SNAPSHOT_DIR_SYNC.take().is_none(), "missing sync on retry");
            assert_eq!(recovered.wal_stats().frames_since_checkpoint, 1);
            drop(recovered);
            let reopened = open()?;
            assert_eq!(reopened.wal_stats().recovered_frames, 1);
            assert_eq!(reopened.get_blob(&before)?, b"auto-checkpoint");
            assert_eq!(reopened.get_blob(&after)?, b"after failed auto-checkpoint");
        }
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    #[test]
    fn test_encrypted_rotation_handles_snapshot_sync_failures() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_edge_rotation_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir(&dir)?;
        let snapshot = dir.join("agent.tedge");
        let wal = TrajectEdgeDb::wal_path_for(&snapshot);
        let open = |key| TrajectEdgeDb::open_persistent_encrypted(&snapshot, key);
        let old = [0x41; 32];
        let new = [0x42; 32];
        let mut db = open(old)?;
        let first = db.put_blob(b"old-key frame")?;
        let frames = fs::read(&wal)?;
        assert!(!frames.is_empty());

        // Only a failure before installation may roll back the epoch and watermark.
        let backup = dir.join("backup");
        let watermark = db.checkpoint_wal_seq;
        let epoch = db.wal_encryption_epoch;
        fs::rename(&snapshot, &backup)?;
        fs::create_dir(&snapshot)?;
        assert!(matches!(db.checkpoint(), Err(DbError::Io(_))));
        assert_eq!(db.checkpoint_wal_seq, watermark);
        assert_eq!(db.wal_encryption_epoch, epoch);
        fs::remove_dir(&snapshot)?;
        fs::rename(&backup, &snapshot)?;

        // Failure while draining the old WAL leaves a matching old-key snapshot.
        fail_next_snapshot_sync();
        assert!(matches!(db.rotate_encryption_key(new), Err(DbError::Io(_))));
        assert_eq!(fs::read(&wal)?, frames);
        drop(db);
        assert!(open(new).is_err());
        let mut db = open(old)?;
        assert_eq!(db.get_blob(&first)?, b"old-key frame");

        // Let the old-key checkpoint complete, then fail the new-key directory sync.
        let second = db.put_blob(b"before rotation")?;
        AFTER_SNAPSHOT_DIR_SYNC.set(Some(Box::new(|_: &Path| {
            fail_next_snapshot_sync();
            Ok(())
        })));
        assert!(matches!(db.rotate_encryption_key(new), Err(DbError::Io(_))));
        assert_eq!(fs::metadata(&wal)?.len(), 0);
        // The failed handle keeps the new key; its append finishes the pending checkpoint first.
        let third = db.put_blob(b"after rotation")?;
        drop(db);
        assert!(open(old).is_err());
        let mut reopened = open(new)?;
        assert_eq!(reopened.wal_stats().recovered_frames, 1);
        assert_eq!(reopened.get_blob(&first)?, b"old-key frame");
        assert_eq!(reopened.get_blob(&second)?, b"before rotation");
        assert_eq!(reopened.get_blob(&third)?, b"after rotation");

        // Open syncs the snapshot directory only when the WAL is empty.
        reopened.checkpoint()?;
        drop(reopened);
        assert_eq!(fs::metadata(&wal)?.len(), 0);
        fail_next_snapshot_sync();
        assert!(matches!(open(new), Err(DbError::Io(_))));
        let db = open(new)?;
        assert_eq!(db.get_blob(&third)?, b"after rotation");
        drop(db);
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    #[test]
    fn test_rotation_skips_second_wal_reset_only_after_its_own_drain() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_edge_rotation_wal_reset_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir(&dir)?;
        let old = [0x51; 32];
        let new = [0x52; 32];
        let mut outcomes = Vec::new();
        // "frames" still holds an old-key frame, so its rotation drains the WAL under the
        // old key first. The other two rotate with an empty WAL and do not drain:
        // "checkpointed" emptied it on the same handle, and "reopened" got it from open,
        // which cannot tell whether an earlier truncate was ever synced.
        for (name, empty, reopen) in [
            ("frames", false, false),
            ("checkpointed", true, false),
            ("reopened", true, true),
        ] {
            let snapshot = dir.join(format!("{name}.tedge"));
            let wal = TrajectEdgeDb::wal_path_for(&snapshot);
            let open = |key| TrajectEdgeDb::open_persistent_encrypted(&snapshot, key);
            let mut db = open(old)?;
            let first = db.put_blob(b"before rotation")?;
            if empty {
                db.checkpoint()?;
            }
            if reopen {
                drop(db);
                db = open(old)?;
            }
            let wal_len = fs::metadata(&wal)?.len();
            assert_eq!(wal_len == 0, empty, "{name}");

            // Arm the probe after any reopen: open runs its own directory sync.
            let syncs = SnapshotSyncLog::default();
            record_snapshot_syncs(wal.clone(), syncs.clone());
            let resets = WAL_RESETS.get();
            let checkpoints = db.wal_stats().total_checkpoints;
            let rotated = db.rotate_encryption_key(new);
            AFTER_SNAPSHOT_DIR_SYNC.set(None);
            rotated?;

            // Each rotation truncates and syncs the WAL exactly once before it returns.
            // A drain does so before the new-key snapshot's directory sync, and nothing
            // repeats it after. An empty WAL is truncated and synced after that sync.
            let expected = if empty {
                vec![(0, resets)]
            } else {
                vec![(wal_len, resets), (0, resets + 1)]
            };
            assert_eq!(*syncs.borrow(), expected, "{name}");
            assert_eq!(WAL_RESETS.get(), resets + 1, "{name}");
            let stats = db.wal_stats();
            let rotation_checkpoints = if empty { 1 } else { 2 };
            assert_eq!(stats.total_checkpoints, checkpoints + rotation_checkpoints);
            assert_eq!((stats.frames_since_checkpoint, stats.bytes_since_checkpoint), (0, 0));
            assert_eq!(fs::metadata(&wal)?.len(), 0);

            // The next append must start a new-key WAL, as after a truncating checkpoint.
            let second = db.put_blob(b"after rotation")?;
            let appended = fs::metadata(&wal)?.len();
            drop(db);
            assert!(open(old).is_err());
            let reopened = open(new)?;
            assert_eq!(reopened.wal_stats().recovered_frames, 1, "{name}");
            assert_eq!(reopened.get_blob(&first)?, b"before rotation");
            assert_eq!(reopened.get_blob(&second)?, b"after rotation");
            outcomes.push((appended, reopened.wal_stats().wal_seq, reopened.stats().blobs));
        }
        assert!(outcomes.iter().all(|o| *o == outcomes[0]), "{outcomes:?}");
        fs::remove_dir_all(dir)?;
        Ok(())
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
            ).unwrap();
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
            db.ingest_sensor_frame("ep-crash", 1000, "imu", vec![0.1, 0.2, 9.8]).unwrap();
            db.ingest_sensor_frame("ep-crash", 1010, "imu", vec![0.1, 0.25, 9.8]).unwrap();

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
            reopened.ingest_sensor_frame("ep-crash", 2000, "imu", vec![0.2, 0.3, 9.8]).unwrap();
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
        let wal_session1 = s1.export_wal_bytes().unwrap();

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
        let wal_combined = s2.export_wal_bytes().unwrap();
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
        ).unwrap();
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
        let mut wal_with_bad_verified_frame = src.export_wal_bytes().unwrap();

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

    #[test]
    fn test_prolly_tree_determinism_locality_5000_diff_and_dos_bounds() {
        // 1. History-independent determinism: forward, reverse, and shuffled order produce identical tree
        let mut entries_fwd: Vec<(String, [u8; 32])> = (0..5_000u32)
            .map(|i| {
                let k = format!("span:sp_{i:06}");
                let v = blake3::hash(format!("val-{i}").as_bytes());
                (k, v)
            })
            .collect();
        let mut entries_rev = entries_fwd.clone();
        entries_rev.reverse();
        let mut entries_shuf = entries_fwd.clone();
        // Deterministic Fisher-Yates shuffle
        let mut rng = 0x1234_5678_9ABC_DEF0u64;
        for i in (1..entries_shuf.len()).rev() {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let j = (rng as usize) % (i + 1);
            entries_shuf.swap(i, j);
        }

        let t_fwd = ProllySyncTree::from_entries(entries_fwd.clone());
        let t_rev = ProllySyncTree::from_entries(entries_rev);
        let t_shuf = ProllySyncTree::from_entries(entries_shuf);
        assert_eq!(t_fwd.root_hash(), t_rev.root_hash());
        assert_eq!(t_fwd.root_hash(), t_shuf.root_hash());
        assert_eq!(t_fwd.height(), t_shuf.height());
        assert_eq!(t_fwd.total_items(), 5_000);
        assert!(
            t_fwd.height() <= 5,
            "Prolly-Tree depth must be O(log_16 N) <= 5, got {}",
            t_fwd.height()
        );
        assert!(
            t_fwd.summary().wire_bytes() < 1024,
            "Root summary must stay compact (< 1 KiB), got {} B",
            t_fwd.summary().wire_bytes()
        );

        // 2. O(1) zero-diff root match
        let zero_diff = prolly_reconcile_diff(&t_fwd, &t_shuf);
        assert!(zero_diff.missing_on_remote.is_empty());
        assert!(zero_diff.missing_on_local.is_empty());
        assert_eq!(zero_diff.rounds, 1);
        assert!(zero_diff.handshake_bytes_exchanged < 1024);

        // 3. O(log N) single-key mutation locality
        let mut plus_one = entries_fwd.clone();
        plus_one.push((
            "span:sp_002500_inserted".into(),
            blake3::hash(b"single-new-entry"),
        ));
        let t_plus_one = ProllySyncTree::from_entries(plus_one);
        let base_hashes: HashSet<[u8; 32]> = t_fwd.nodes.iter().map(|(h, _)| *h).collect();
        let touched = t_plus_one
            .nodes
            .iter()
            .filter(|(h, _)| !base_hashes.contains(h))
            .count();
        assert!(
            touched <= (t_plus_one.height() as usize) * 3,
            "Single-key insert must touch only O(log N) nodes, touched {touched} of {} (height={})",
            t_plus_one.node_count(),
            t_plus_one.height()
        );

        // 4. Exact bidirectional diff on 5,000 shared + 15 local-only + 10 remote-only + 5 updated
        let mut local_entries = entries_fwd.clone();
        let mut remote_entries = entries_fwd.clone();
        let mut expected_missing_remote = Vec::new();
        let mut expected_missing_local = Vec::new();

        for i in 0..15u32 {
            let k = format!("span:local_only_{i:03}");
            local_entries.push((k.clone(), blake3::hash(k.as_bytes())));
            expected_missing_remote.push(k);
        }
        for i in 0..10u32 {
            let k = format!("span:remote_only_{i:03}");
            remote_entries.push((k.clone(), blake3::hash(k.as_bytes())));
            expected_missing_local.push(k);
        }
        for idx in [10usize, 777, 2048, 3333, 4990] {
            let k = local_entries[idx].0.clone();
            local_entries[idx].1 = blake3::hash(format!("updated-local-{idx}").as_bytes());
            expected_missing_remote.push(k.clone());
            expected_missing_local.push(k);
        }
        expected_missing_remote.sort();
        expected_missing_local.sort();

        let t_local = ProllySyncTree::from_entries(local_entries);
        let t_remote = ProllySyncTree::from_entries(remote_entries);
        let diff = TrajectEdgeDb::prolly_reconcile_diff(&t_local, &t_remote);
        assert_eq!(diff.missing_on_remote, expected_missing_remote);
        assert_eq!(diff.missing_on_local, expected_missing_local);
        assert!(diff.rounds <= 6, "expected <= 6 rounds, got {}", diff.rounds);

        // 5. Empty & height-mismatch edge cases
        let t_empty = ProllySyncTree::from_entries(Vec::new());
        let d_ee = prolly_reconcile_diff(&t_empty, &t_empty);
        assert_eq!(d_ee.rounds, 1);
        assert!(d_ee.missing_on_remote.is_empty() && d_ee.missing_on_local.is_empty());

        let t_tiny = ProllySyncTree::from_entries(entries_fwd.drain(..3).collect());
        assert_eq!(t_tiny.height(), 1);
        let d_height = prolly_reconcile_diff(&t_fwd, &t_tiny);
        assert_eq!(d_height.missing_on_remote.len(), 4_997);
        assert!(d_height.missing_on_local.is_empty());
        let d_rev_h = prolly_reconcile_diff(&t_tiny, &t_fwd);
        assert!(d_rev_h.missing_on_remote.is_empty());
        assert_eq!(d_rev_h.missing_on_local.len(), 4_997);

        // 6. DoS / tampered request bounds on `children_for_hashes`
        let mut huge_req: Vec<[u8; 32]> = t_fwd.nodes.iter().map(|(h, _)| *h).collect();
        // Ensure > MAX_PROLLY_REQUEST_HASHES unique + duplicates + forged hashes
        while huge_req.len() < 400 {
            huge_req.push(blake3::hash(format!("forged-{}", huge_req.len()).as_bytes()));
        }
        let dup_hash = t_fwd.nodes[0].0;
        for _ in 0..100 {
            huge_req.push(dup_hash);
        }
        let details = t_fwd.children_for_hashes(&huge_req);
        assert!(details.len() <= MAX_PROLLY_REQUEST_HASHES);
        let total_items_out: usize = details
            .iter()
            .map(|d| match d {
                ProllyNodeDetail::Internal { children, .. } => children.len(),
                ProllyNodeDetail::Leaf { entries, .. } => entries.len(),
            })
            .sum();
        assert!(total_items_out <= MAX_PROLLY_RESPONSE_ITEMS);

        // Purely forged hashes return empty vec cleanly
        let forged = [blake3::hash(b"does-not-exist-1"), blake3::hash(b"does-not-exist-2")];
        assert!(t_fwd.children_for_hashes(&forged).is_empty());
    }

    #[test]
    fn test_prolly_sync_end_to_end_all_namespaces_and_lww_convergence() {
        let mut edge_a = TrajectEdgeDb::new();
        let mut edge_b = TrajectEdgeDb::new();

        // Shared base with multi-chunk (> 8 KiB) FastCDC blob, Merkle conversation, and LWW memory
        let big_sys = "Prolly sync shared system policy block for FastCDC verification. ".repeat(180);
        let mut convo = vec![("system".to_string(), big_sys)];
        for t in 1..=20 {
            convo.push((
                if t % 2 == 1 { "user" } else { "assistant" }.into(),
                format!("Shared turn #{t}: deterministic offline edge telemetry pass {t}."),
            ));
            let _ = edge_a.ingest_messages(
                "tr-prolly",
                &convo,
                EdgeSpanMeta {
                    span_id: Some(format!("sp-{t:03}")),
                    model: Some("phi-4-mini".into()),
                    timestamp_ms: 1_000 + t as u64,
                    latency_ms: 20.0,
                    ..Default::default()
                },
            );
        }
        edge_a
            .remember(
                "mem-shared",
                "alice",
                "Alice deploys on Raspberry Pi 5",
                Some(vec![0.5, -0.3, 0.8, 0.1, 0.2, -0.4, 0.7, 0.9]),
                1_000,
                0.8,
            )
            .unwrap();

        // Initial sync A -> B using ONLY Prolly-Tree reconciliation + `build_sync_delta_for_keys`
        let init_diff =
            TrajectEdgeDb::prolly_reconcile_diff(&edge_a.prolly_sync_tree(), &edge_b.prolly_sync_tree());
        assert!(!init_diff.missing_on_remote.is_empty());
        assert!(init_diff.missing_on_local.is_empty());
        let init_delta = edge_a.build_sync_delta_for_keys(&init_diff.missing_on_remote);
        let init_apply = edge_b.apply_sync_delta(&init_delta).unwrap();
        assert_eq!(init_apply.spans_inserted, 20);
        assert_eq!(init_apply.memories_inserted, 1);
        assert_eq!(
            edge_a.prolly_sync_summary().root_hash,
            edge_b.prolly_sync_summary().root_hash,
            "Replicas must converge to identical Prolly root hash after initial sync"
        );

        // Now diverge BOTH sides:
        // - Edge A adds 3 new turns + invalidates `mem-shared` + adds a new memory + graph edge
        // - Edge B adds a newer span on a separate trace + updates `mem-b-only`
        for t in 21..=23 {
            convo.push((
                if t % 2 == 1 { "user" } else { "assistant" }.into(),
                format!("Edge-A incremental turn #{t}"),
            ));
            let _ = edge_a.ingest_messages(
                "tr-prolly",
                &convo,
                EdgeSpanMeta {
                    span_id: Some(format!("sp-{t:03}")),
                    model: Some("phi-4-mini".into()),
                    timestamp_ms: 2_000 + t as u64,
                    latency_ms: 19.0,
                    ..Default::default()
                },
            );
        }
        assert!(edge_a.invalidate_memory("mem-shared", 3_000).unwrap());
        edge_a
            .remember("mem-a-new", "alice", "Alice upgraded to Jetson Orin", None, 3_000, 0.95)
            .unwrap();
        edge_a.add_memory_edge("mem-a-new", "supersedes", "mem-shared").unwrap();

        edge_b
            .ingest_span(EdgeSpan {
                span_id: "sp-b-1".into(),
                trace_id: "tr-edge-b".into(),
                name: "local.sensor".into(),
                output_text: Some("Edge-B autonomous telemetry event".into()),
                timestamp_ms: 3_500,
                ..Default::default()
            })
            .unwrap();
        edge_b
            .remember("mem-b-only", "bob", "Bob prefers local WASM mode", None, 3_500, 0.9)
            .unwrap();

        // Bidirectional Prolly reconciliation!
        let bidi = TrajectEdgeDb::prolly_reconcile_diff(
            &edge_a.prolly_sync_tree(),
            &edge_b.prolly_sync_tree(),
        );
        assert!(bidi.missing_on_remote.contains(&"mem:mem-shared".to_string()));
        assert!(bidi.missing_on_remote.contains(&"mem:mem-a-new".to_string()));
        assert!(bidi.missing_on_remote.contains(&"span:sp-023".to_string()));
        assert!(bidi.missing_on_local.contains(&"span:sp-b-1".to_string()));
        assert!(bidi.missing_on_local.contains(&"mem:mem-b-only".to_string()));

        // Apply A -> B and B -> A deltas built ONLY for exact Prolly-diffed keys!
        let delta_a_to_b = edge_a.build_sync_delta_for_keys(&bidi.missing_on_remote);
        let delta_b_to_a = edge_b.build_sync_delta_for_keys(&bidi.missing_on_local);
        assert_eq!(delta_a_to_b.spans.len(), 3);
        assert_eq!(delta_b_to_a.spans.len(), 1);

        let app_b = edge_b.apply_sync_delta(&delta_a_to_b).unwrap();
        let app_a = edge_a.apply_sync_delta(&delta_b_to_a).unwrap();
        assert_eq!(app_b.spans_inserted, 3);
        assert_eq!(app_b.memories_updated, 1); // invalidated `mem-shared` converged via LWW!
        assert_eq!(app_b.memories_inserted, 1);
        assert_eq!(app_b.edges_inserted, 1);
        assert_eq!(app_a.spans_inserted, 1);
        assert_eq!(app_a.memories_inserted, 1);

        // Both peers now match bit-for-bit with O(1) 1-round Prolly root match!
        let final_diff = TrajectEdgeDb::prolly_reconcile_diff(
            &edge_a.prolly_sync_tree(),
            &edge_b.prolly_sync_tree(),
        );
        assert_eq!(final_diff.rounds, 1);
        assert!(final_diff.missing_on_remote.is_empty());
        assert!(final_diff.missing_on_local.is_empty());
        assert_eq!(
            edge_a.prolly_sync_summary().root_hash,
            edge_b.prolly_sync_summary().root_hash
        );

        // Malformed keys in `build_sync_delta_for_keys` never panic
        let empty_malformed = edge_a.build_sync_delta_for_keys(&[
            "chunk:not-hex".into(),
            "node:1234".into(),
            "unknown:abc".into(),
        ]);
        assert!(empty_malformed.chunks.is_empty() && empty_malformed.spans.is_empty());
    }

    #[test]
    fn test_fwht_4bit_rabitq_orthogonality_recall_and_snapshot_compat() {
        // 1. Verify exact orthogonality (norm & inner-product preservation) for power-of-2 & non-power-of-2 dims
        let mut rng = 0xD1B5_4A32_D192_ED03u64;
        let mut rand_f32 = || -> f32 {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (((rng >> 40) as f32) / ((1u32 << 24) as f32)) * 2.0 - 1.0
        };

        for dim in [17usize, 128, 384] {
            let x: Vec<f32> = (0..dim).map(|_| rand_f32()).collect();
            let y: Vec<f32> = (0..dim).map(|_| rand_f32()).collect();
            let orig_dot: f32 = x.iter().zip(&y).map(|(a, b)| a * b).sum();
            let orig_norm: f32 = x.iter().map(|a| a * a).sum::<f32>().sqrt();
            let mut rx = x.clone();
            let mut ry = y.clone();
            fwht_rotate_edge(&mut rx);
            fwht_rotate_edge(&mut ry);
            let rot_dot: f32 = rx.iter().zip(&ry).map(|(a, b)| a * b).sum();
            let rot_norm: f32 = rx.iter().map(|a| a * a).sum::<f32>().sqrt();
            assert!(
                (orig_norm - rot_norm).abs() < 1e-3,
                "dim={dim}: norm mismatch {orig_norm} vs {rot_norm}"
            );
            assert!(
                (orig_dot - rot_dot).abs() < 1e-3,
                "dim={dim}: dot mismatch {orig_dot} vs {rot_dot}"
            );
        }

        // 2. Recall@10 >= 0.97 on 1,500 x 128d clustered embeddings + 8x compression vs f32
        const N: usize = 1_500;
        const D: usize = 128;
        const CLUSTERS: usize = 20;
        let centers: Vec<Vec<f32>> = (0..CLUSTERS)
            .map(|_| (0..D).map(|_| rand_f32()).collect())
            .collect();

        let mut db = TrajectEdgeDb::new();
        let mut raw_vecs: Vec<(String, Vec<f32>, f32)> = Vec::with_capacity(N);
        for i in 0..N {
            let c = &centers[i % CLUSTERS];
            let v: Vec<f32> = (0..D).map(|j| c[j] + 0.35 * rand_f32()).collect();
            let norm = v.iter().map(|&x| (x as f64) * (x as f64)).sum::<f64>().sqrt() as f32;
            let id = format!("v_{i:04}");
            db.upsert_vector(&id, "kb", &v, None, BTreeMap::new()).unwrap();
            raw_vecs.push((id, v, norm));
        }

        // 4-bit RaBitQ code bytes == N * (D / 2) == 8x smaller than f32 (N * D * 4)
        assert_eq!(db.rabitq4_code_bytes(), N * (D / 2));

        let mut queries: Vec<Vec<f32>> = Vec::with_capacity(25);
        for q in 0..25 {
            let c = &centers[q % CLUSTERS];
            queries.push((0..D).map(|j| c[j] + 0.35 * rand_f32()).collect());
        }

        let measure_recall = |target_db: &TrajectEdgeDb| -> (f64, f64) {
            let mut sum_r4 = 0.0f64;
            let mut sum_auto = 0.0f64;
            for q in &queries {
                let qn = q.iter().map(|&x| (x as f64) * (x as f64)).sum::<f64>().sqrt() as f32;
                let mut exact: Vec<(f64, &str)> = raw_vecs
                    .iter()
                    .map(|(id, v, vn)| {
                        (score_f32_slices(v, *vn, q, f64::from(qn), EdgeDistanceMetric::Cosine), id.as_str())
                    })
                    .collect();
                exact.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(b.1)));
                let truth: HashSet<&str> = exact[..10].iter().map(|(_, id)| *id).collect();

                let h_r4 = target_db.search_vectors_rabitq4(q, Some("kb"), 10);
                let h_auto = target_db.search_vectors(q, Some("kb"), 10);
                sum_r4 += h_r4.iter().filter(|h| truth.contains(h.id.as_str())).count() as f64 / 10.0;
                sum_auto +=
                    h_auto.iter().filter(|h| truth.contains(h.id.as_str())).count() as f64 / 10.0;
            }
            (sum_r4 / queries.len() as f64, sum_auto / queries.len() as f64)
        };

        let (rec_r4, rec_auto) = measure_recall(&db);
        assert!(rec_r4 >= 0.97, "RaBitQ4 Recall@10 {rec_r4:.4} < 0.97");
        assert!(rec_auto >= 0.97, "Auto RaBitQ4 Recall@10 {rec_auto:.4} < 0.97");

        // 3. Verify Dot and L2 metrics with RaBitQ4 also return exact top-1
        let probe = &raw_vecs[42].1;
        let dot_hits = db.search_vectors_rabitq4_with_metric(probe, Some("kb"), 5, EdgeDistanceMetric::Dot);
        let l2_hits = db.search_vectors_rabitq4_with_metric(probe, Some("kb"), 5, EdgeDistanceMetric::L2);
        assert!(!dot_hits.is_empty());
        assert_eq!(l2_hits[0].id, "v_0042");

        // 4. Verify `.tedge` v2 binary snapshot reload deterministically rebuilds `rabitq4` codes!
        let snap = db.to_bytes().unwrap();
        let restored = TrajectEdgeDb::from_bytes(&snap).unwrap();
        assert_eq!(restored.rabitq4_code_bytes(), N * (D / 2));
        let (rec_r4_reloaded, _) = measure_recall(&restored);
        assert!(
            rec_r4_reloaded >= 0.97,
            "Reloaded RaBitQ4 Recall@10 {rec_r4_reloaded:.4} < 0.97"
        );

        // 5. Zero vector, odd dimension, and NaN query edge cases
        let mut edge_db = TrajectEdgeDb::new();
        edge_db.upsert_vector("z", "t", &[0.0; 17], None, BTreeMap::new()).unwrap();
        edge_db.upsert_vector("a", "t", &[1.0; 17], None, BTreeMap::new()).unwrap();
        let odd_hits = edge_db.search_vectors_rabitq4(&[1.0; 17], Some("t"), 2);
        // The zero vector has no cosine.
        assert_eq!(odd_hits.len(), 1);
        assert_eq!(odd_hits[0].id, "a");
        assert!(edge_db.search_vectors_rabitq4(&[f32::NAN; 17], Some("t"), 2).is_empty());
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn test_encrypted_tede_snapshot_roundtrip_forensic_zero_plaintext_and_fail_closed() {
        let key = [0x37u8; 32];
        let wrong_key = [0x99u8; 32];

        let mut db = TrajectEdgeDb::new();
        assert!(!db.is_encrypted());
        db.set_encryption_key(key).unwrap();
        assert!(db.is_encrypted());

        // Redacted Debug must never leak raw key bytes
        let dbg_str = format!("{db:?}");
        assert!(dbg_str.contains("REDACTED"));
        assert!(!dbg_str.contains("55, 55, 55, 55"));

        let secret_prompt = "CANARY_PROMPT_TOP_SECRET_LAUNCH_CODE_88421";
        let secret_memory = "CANARY_MEMORY_PRIVATE_HEALTH_RECORD_99310";
        let secret_vector_text = "CANARY_VECTOR_CONFIDENTIAL_CONTRACT_77219";
        let secret_blob = "CANARY_BLOB_PROPRIETARY_WEIGHTS_66108";

        let res = db.ingest_messages(
            "trace-enc-1",
            &[
                ("system".into(), "You are a confidential edge assistant.".into()),
                ("user".into(), secret_prompt.into()),
            ],
            EdgeSpanMeta {
                span_id: Some("sp-enc-1".into()),
                model: Some("local-enc-7b".into()),
                ..Default::default()
            },
        ).unwrap();
        db.remember(
            "mem-enc-1",
            "alice",
            secret_memory,
            Some(vec![1.0, 0.25, 0.5, 0.0]),
            1000,
            0.95,
        )
        .unwrap();
        db.upsert_vector(
            "vec-enc-1",
            "vault",
            &[0.9, 0.1, 0.4, 0.2],
            Some(secret_vector_text),
            BTreeMap::new(),
        )
        .unwrap();
        let blob_hash = db.put_blob(secret_blob.as_bytes()).unwrap();

        // Automatic TEDE v1 emission via to_bytes() and to_snapshot_bytes()
        let sealed1 = db.to_bytes().unwrap();
        let sealed2 = db.to_snapshot_bytes().unwrap();
        assert_eq!(&sealed1[0..4], &EDGE_ENCRYPTED_MAGIC);
        assert_eq!(u16::from_le_bytes([sealed1[4], sealed1[5]]), 1);
        assert_eq!(u16::from_le_bytes([sealed1[6], sealed1[7]]), 0);
        // Distinct 192-bit nonces and ciphertexts on every export (IND-CPA)
        assert_ne!(&sealed1[8..32], &sealed2[8..32]);
        assert_ne!(&sealed1[32..], &sealed2[32..]);

        // Forensic zero-plaintext check: zero secret canaries or TEDG inner magic in sealed bytes
        for canary in [
            secret_prompt.as_bytes(),
            secret_memory.as_bytes(),
            secret_vector_text.as_bytes(),
            secret_blob.as_bytes(),
            b"alice",
            b"trace-enc-1",
            &key[..],
        ] {
            assert!(
                !contains_subslice(&sealed1, canary),
                "encrypted TEDE snapshot leaked plaintext canary!"
            );
        }

        // Opening without key -> FAIL CLOSED with PermissionDenied
        match TrajectEdgeDb::from_bytes(&sealed1) {
            Err(DbError::PermissionDenied(msg)) => {
                assert!(msg.contains("encrypted .tedge snapshot requires encryption key"));
            }
            other => panic!("expected PermissionDenied without key, got {other:?}"),
        }

        // Opening with wrong key -> FAIL CLOSED
        assert!(TrajectEdgeDb::from_snapshot_bytes_with_key(&sealed1, Some(wrong_key)).is_err());

        // 1-bit flip in header/version/flags/nonce/ciphertext/tag -> ALL FAIL CLOSED
        for flip_idx in [0usize, 4, 6, 8, 20, 31, 32, sealed1.len() / 2, sealed1.len() - 1] {
            let mut tampered = sealed1.clone();
            tampered[flip_idx] ^= 0x01;
            assert!(
                TrajectEdgeDb::from_snapshot_bytes_with_key(&tampered, Some(key)).is_err(),
                "1-bit flip at offset {flip_idx} was not rejected!"
            );
        }

        // Opening with right key restores 100% of turns, memories, vectors, and blobs
        let restored = TrajectEdgeDb::from_snapshot_bytes_with_key(&sealed1, Some(key)).unwrap();
        assert!(restored.is_encrypted());
        let msgs = restored.reconstruct_conversation(&res.head_hash).unwrap();
        assert_eq!(msgs[1].1, secret_prompt);
        let mems = restored.recall_memory("alice", secret_memory, None, Some(2000), 5);
        assert_eq!(mems.len(), 1);
        assert_eq!(mems[0].content, secret_memory);
        let vhits = restored.search_vectors(&[0.9, 0.1, 0.4, 0.2], Some("vault"), 3);
        assert_eq!(vhits[0].id, "vec-enc-1");
        assert_eq!(vhits[0].text.as_deref(), Some(secret_vector_text));
        assert_eq!(restored.get_blob(&blob_hash).unwrap(), secret_blob.as_bytes());

        // Plaintext downgrade blocked when key is supplied; plaintext backward compat works with None
        let mut plain_db = TrajectEdgeDb::new();
        plain_db.put_blob(b"public data").unwrap();
        let plain_snap = plain_db.to_bytes().unwrap();
        assert_eq!(&plain_snap[0..4], &EDGE_MAGIC);
        assert!(matches!(
            TrajectEdgeDb::from_snapshot_bytes_with_key(&plain_snap, Some(key)),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(TrajectEdgeDb::from_bytes(&plain_snap).is_ok());

        // clear_encryption_key turns off encryption cleanly
        let mut cleared = restored;
        cleared.clear_encryption_key();
        assert!(!cleared.is_encrypted());
        assert_eq!(&cleared.to_bytes().unwrap()[0..4], &EDGE_MAGIC);
    }

    #[test]
    fn test_passphrase_kdf_validation_and_roundtrip() {
        let mut db = TrajectEdgeDb::new();
        assert!(db.set_encryption_passphrase("", b"12345678").is_err());
        assert!(db.set_encryption_passphrase("secret-pass", b"short").is_err());

        let salt = b"edge-device-salt-01";
        db.set_encryption_passphrase("correct-horse-battery-staple", salt)
            .unwrap();
        assert!(db.is_encrypted());
        db.remember("m-pass", "u1", "CANARY_PASSPHRASE_SECRET", None, 100, 0.9)
            .unwrap();
        let sealed = db.to_bytes().unwrap();
        assert_eq!(&sealed[0..4], &EDGE_ENCRYPTED_MAGIC);
        assert!(!contains_subslice(&sealed, b"CANARY_PASSPHRASE_SECRET"));

        let derived = xchacha20::derive_edge_key_from_passphrase(
            b"correct-horse-battery-staple",
            salt,
            xchacha20::DEFAULT_KDF_ROUNDS,
        );
        let opened = TrajectEdgeDb::from_snapshot_bytes_with_key(&sealed, Some(derived)).unwrap();
        let hits = opened.recall_memory("u1", "CANARY_PASSPHRASE_SECRET", None, Some(200), 3);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].content, "CANARY_PASSPHRASE_SECRET");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_encrypted_wal_tewe_disk_forensic_torn_tail_tamper_and_key_rotation() {
        let key1 = [0x11u8; 32];
        let key2 = [0x22u8; 32];
        let wrong_key = [0x33u8; 32];

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_edge_enc_wal_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("vault.tedge");
        let wal_path = dir.join("vault.tedge.wal");

        let canary_turn = "CANARY_WAL_TURN_XCHACHA_CONFIDENTIAL_55123";
        let canary_mem = "CANARY_WAL_MEM_SECRET_BIO_44098";
        let canary_vec = "CANARY_WAL_VEC_DOC_PRIVATE_33876";

        // 1. Open encrypted persistent DB with WAL, write 3 mutations without checkpointing
        let head_hash = {
            let mut db =
                TrajectEdgeDb::open_with_wal_encrypted(&snap_path, &wal_path, key1).unwrap();
            db.set_wal_checkpoint_threshold(0);
            let r = db.ingest_messages(
                "tr-wal-enc",
                &[
                    ("system".into(), "Confidential system prompt".into()),
                    ("user".into(), canary_turn.into()),
                ],
                EdgeSpanMeta {
                    span_id: Some("sp-wal-enc-1".into()),
                    ..Default::default()
                },
            ).unwrap();
            db.remember("m-wal-enc-1", "bob", canary_mem, None, 500, 0.9)
                .unwrap();
            db.upsert_vector(
                "v-wal-enc-1",
                "sec",
                &[0.5, 0.5, 0.5, 0.5],
                Some(canary_vec),
                BTreeMap::new(),
            )
            .unwrap();
            db.sync_wal().unwrap();
            r.head_hash
        };

        // 2. Forensic disk walk: BOTH .tedge AND .tedge.wal must contain ZERO plaintext canaries!
        let snap_bytes = fs::read(&snap_path).unwrap();
        let wal_bytes = fs::read(&wal_path).unwrap();
        assert_eq!(&snap_bytes[0..4], &EDGE_ENCRYPTED_MAGIC);
        assert_eq!(&wal_bytes[0..4], &EDGE_WAL_MAGIC);
        assert_eq!(&wal_bytes[5..9], &EDGE_WAL_ENC_FRAME_MAGIC);
        for canary in [
            canary_turn.as_bytes(),
            canary_mem.as_bytes(),
            canary_vec.as_bytes(),
            b"Confidential system prompt",
            b"tr-wal-enc",
            b"sp-wal-enc-1",
            b"TDWF",
        ] {
            assert!(
                !contains_subslice(&snap_bytes, canary),
                ".tedge file leaked plaintext canary!"
            );
            assert!(
                !contains_subslice(&wal_bytes, canary),
                ".tedge.wal file leaked plaintext canary!"
            );
        }

        // 3. Plaintext open / wrong key / unencrypted WAL replay -> ALL FAIL CLOSED
        assert!(matches!(
            TrajectEdgeDb::open_file(&snap_path),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(TrajectEdgeDb::open_with_wal_encrypted(&snap_path, &wal_path, wrong_key).is_err());

        let mut plain_probe = TrajectEdgeDb::new();
        assert!(matches!(
            plain_probe.apply_wal_bytes(&wal_bytes),
            Err(DbError::PermissionDenied(_))
        ));

        let mut wrong_probe = TrajectEdgeDb::new();
        wrong_probe.set_encryption_key(wrong_key).unwrap();
        assert!(wrong_probe.apply_wal_bytes(&wal_bytes).is_err());

        // 4. 1-bit flip anywhere in encrypted TEWE frame (magic, version, seq, nonce, ct, tag) -> FAIL CLOSED!
        for flip_offset in [5usize, 9, 13, 21, 45, 49, 60, wal_bytes.len() - 1] {
            let mut bad_wal = wal_bytes.clone();
            bad_wal[flip_offset] ^= 0x01;
            let mut probe = TrajectEdgeDb::new();
            probe.set_encryption_key(key1).unwrap();
            assert!(
                probe.apply_wal_bytes(&bad_wal).is_err(),
                "1-bit flip in TEWE WAL at offset {flip_offset} must fail closed, not silently truncate!"
            );
        }

        // 5. True EOF torn tail on TEWE WAL (appending a truncated 4th TEWE frame) -> heals cleanly!
        let mut torn_wal = wal_bytes.clone();
        // Append first 30 bytes of a real TEWE frame (< 44B header) -> true EOF torn tail
        torn_wal.extend_from_slice(&wal_bytes[5..35]);
        let mut torn_probe = TrajectEdgeDb::new();
        torn_probe.set_encryption_key(key1).unwrap();
        let rep1 = torn_probe.apply_wal_bytes(&torn_wal).unwrap();
        assert_eq!(rep1.frames_replayed, 3);
        assert_eq!(rep1.truncated_tail_bytes, 30);

        // Also test torn tail inside TEWE ciphertext body (frame_end > file_len)
        let mut torn_body = wal_bytes.clone();
        let first_ct_len = u32::from_le_bytes(wal_bytes[45..49].try_into().unwrap()) as usize;
        let first_frame_len = EDGE_WAL_ENC_FRAME_HEADER_BYTES + first_ct_len;
        let partial_len = EDGE_WAL_ENC_FRAME_HEADER_BYTES + 10;
        assert!(partial_len < first_frame_len);
        torn_body.extend_from_slice(&wal_bytes[5..5 + partial_len]);
        let mut torn_probe2 = TrajectEdgeDb::new();
        torn_probe2.set_encryption_key(key1).unwrap();
        let rep2 = torn_probe2.apply_wal_bytes(&torn_body).unwrap();
        assert_eq!(rep2.frames_replayed, 3);
        assert_eq!(rep2.truncated_tail_bytes, partial_len);

        // 6. Reopen with right key, verify 100% WAL recovery, checkpoint, and rotate key1 -> key2!
        {
            let mut db =
                TrajectEdgeDb::open_with_wal_encrypted(&snap_path, &wal_path, key1).unwrap();
            assert_eq!(db.wal_stats().recovered_frames, 3);
            assert_eq!(
                db.reconstruct_conversation(&head_hash).unwrap()[1].1,
                canary_turn
            );
            assert_eq!(
                db.recall_memory("bob", canary_mem, None, Some(600), 3)[0].content,
                canary_mem
            );
            assert_eq!(
                db.search_vectors(&[0.5, 0.5, 0.5, 0.5], Some("sec"), 2)[0]
                    .text
                    .as_deref(),
                Some(canary_vec)
            );

            // Rotate key1 -> key2: atomically rewrites TEDE snapshot & truncates WAL!
            db.rotate_encryption_key(key2).unwrap();
            assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);
            // Append post-rotation encrypted WAL frame under key2
            db.remember("m-wal-enc-2", "bob", "CANARY_POST_ROTATION_KEY2", None, 700, 0.8)
                .unwrap();
            db.sync_wal().unwrap();
        }

        // Old key1 MUST fail closed on rotated DB; new key2 restores everything including post-rotation WAL!
        assert!(TrajectEdgeDb::open_with_wal_encrypted(&snap_path, &wal_path, key1).is_err());
        let final_db =
            TrajectEdgeDb::open_with_wal_encrypted(&snap_path, &wal_path, key2).unwrap();
        assert_eq!(
            final_db.reconstruct_conversation(&head_hash).unwrap()[1].1,
            canary_turn
        );
        assert_eq!(
            final_db
                .recall_memory("bob", "CANARY_POST_ROTATION_KEY2", None, Some(800), 3)
                .len(),
            1
        );
        assert_eq!(final_db.stats().memories, 2);

        // Forensic check after rotation
        let rotated_snap = fs::read(&snap_path).unwrap();
        let rotated_wal = fs::read(&wal_path).unwrap();
        assert!(!contains_subslice(&rotated_snap, canary_turn.as_bytes()));
        assert!(!contains_subslice(&rotated_wal, b"CANARY_POST_ROTATION_KEY2"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra45_wal_fault_injection_short_write_eio_and_sync_error_all_four_calls() {
        let dir = std::env::temp_dir().join(format!("traject_edge_tra45_fi_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Every fault runs against a plaintext WAL and an encrypted (TEWE) WAL.
        for (key, fault_name, fault) in [None, Some([0x45u8; 32])].into_iter().flat_map(|key| {
            [
                ("short_write", WalFault::ShortWrite(7)),
                ("eio", WalFault::WriteEio),
                ("sync_data_error", WalFault::SyncDataError),
            ]
            .map(|(name, fault)| (key, name, fault))
        }) {
            let fault_name = format!("{}_{fault_name}", if key.is_some() { "enc" } else { "plain" });
            let db_path = dir.join(format!("fault_{fault_name}.tedge"));
            // wal_sync = true so SyncDataError triggers
            let mut db = open_tra45_peer(&db_path, key, true).unwrap();

            // Seed one memory that we will try to invalidate under fault, plus one baseline blob.
            db.remember("m-seed", "alice", "seed-memory", None, 100, 0.9)
                .unwrap();
            let ok_blob_before = db.put_blob(b"ok-blob-before").unwrap();

            // 1. put_blob under fault -> Err, zero effect in memory, WAL cut back cleanly
            set_next_wal_fault(Some(fault));
            let err = db.put_blob(b"failed-blob-payload").unwrap_err();
            assert!(
                err.to_string().contains("injected"),
                "{fault_name}: put_blob must surface injected error, got {err}"
            );
            let failed_hash = hex_encode(&blake3::hash(b"failed-blob-payload"));
            assert!(
                db.get_blob(&failed_hash).is_err(),
                "{fault_name}: failed put_blob must leave no blob in memory"
            );
            // Subsequent write after fault must succeed!
            let ok_blob_after = db.put_blob(b"ok-blob-after").unwrap();

            // 2. ingest_messages under fault -> Err, zero spans & zero Merkle nodes left behind
            let turns_fail = vec![("user".to_string(), format!("failed-turn-{fault_name}"))];
            set_next_wal_fault(Some(fault));
            let spans_before = db.stats().spans;
            let nodes_before = db.stats().merkle_nodes;
            let err = db
                .ingest_messages("t1", &turns_fail, EdgeSpanMeta::default())
                .unwrap_err();
            assert!(err.to_string().contains("injected"));
            assert_eq!(
                db.stats().spans,
                spans_before,
                "{fault_name}: failed ingest_messages must not add a span"
            );
            assert_eq!(
                db.stats().merkle_nodes,
                nodes_before,
                "{fault_name}: failed ingest_messages must not add Merkle nodes"
            );
            // Follow-up turn referencing the same user prompt + assistant must succeed and replay!
            let turns_ok = vec![
                ("user".to_string(), format!("failed-turn-{fault_name}")),
                ("assistant".to_string(), "ok-reply".to_string()),
            ];
            let ok_msg = db
                .ingest_messages("t1", &turns_ok, EdgeSpanMeta::default())
                .unwrap();

            // 3. invalidate_memory under fault -> Err, memory remains valid
            set_next_wal_fault(Some(fault));
            let err = db.invalidate_memory("m-seed", 500).unwrap_err();
            assert!(err.to_string().contains("injected"));
            assert!(
                db.recall_memory("alice", "seed-memory", None, Some(600), 5)
                    .iter()
                    .any(|m| m.id == "m-seed"),
                "{fault_name}: failed invalidate_memory must leave memory valid"
            );
            // Now invalidate cleanly
            assert!(db.invalidate_memory("m-seed", 900).unwrap());

            // 4. ingest_sensor_frame under fault -> Err, zero frames added
            let frames_before = db.stats().sensor_frames;
            set_next_wal_fault(Some(fault));
            let err = db
                .ingest_sensor_frame("ep1", 1000, "imu", vec![1.0, 2.0, 3.0])
                .unwrap_err();
            assert!(err.to_string().contains("injected"));
            assert_eq!(
                db.stats().sensor_frames,
                frames_before,
                "{fault_name}: failed ingest_sensor_frame must not add frame"
            );
            db.ingest_sensor_frame("ep1", 2000, "imu", vec![4.0, 5.0, 6.0])
                .unwrap();

            drop(db);

            // Reopen MUST succeed with EVERY Ok call present and ZERO Err calls present!
            let reopened = open_tra45_peer(&db_path, key, false)
                .unwrap_or_else(|e| panic!("{fault_name}: reopen failed after faults: {e}"));
            assert_eq!(
                reopened.get_blob(&ok_blob_before).unwrap().as_slice(),
                b"ok-blob-before"
            );
            assert_eq!(
                reopened.get_blob(&ok_blob_after).unwrap().as_slice(),
                b"ok-blob-after"
            );
            assert!(reopened.get_blob(&failed_hash).is_err());
            assert_eq!(reopened.stats().spans, 1);
            assert_eq!(
                reopened.reconstruct_conversation(&ok_msg.head_hash).unwrap(),
                turns_ok
            );
            assert!(
                reopened
                    .recall_memory("alice", "seed-memory", None, Some(950), 5)
                    .is_empty(),
                "{fault_name}: succeeded invalidate_memory(900) must be replayed"
            );
            assert!(
                !reopened
                    .recall_memory("alice", "seed-memory", None, Some(500), 5)
                    .is_empty(),
                "{fault_name}: failed invalidate_memory(500) must NOT be replayed"
            );
            let sframes = reopened.get_sensor_frames(Some("ep1"), Some("imu")).unwrap();
            assert_eq!(sframes.len(), 1);
            assert_eq!(sframes[0].timestamp_ms, 2000);
            assert_eq!(sframes[0].values, vec![4.0, 5.0, 6.0]);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    // Plaintext persistent handle for `None`, encrypted (TEDE snapshot + TEWE WAL) for a key.
    fn open_tra45_peer(path: &Path, key: Option<[u8; 32]>, wal_sync: bool) -> Result<TrajectEdgeDb> {
        match key {
            Some(k) => TrajectEdgeDb::open_with_wal_encrypted_options(
                path,
                TrajectEdgeDb::wal_path_for(path),
                k,
                wal_sync,
                DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES,
            ),
            None => TrajectEdgeDb::open_persistent_with_options(
                path,
                wal_sync,
                DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES,
            ),
        }
    }

    // the public add_memory_edge reports a failed append instead of discarding it,
    // and the failed call stores no edge.
    #[test]
    fn test_tra45_add_memory_edge_returns_wal_error_and_stores_nothing() {
        let dir = std::env::temp_dir().join(format!(
            "traject_edge_tra45_edge_err_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("edges.tedge");

        let mut db = TrajectEdgeDb::open_persistent(&db_path).unwrap();
        set_next_wal_fault(Some(WalFault::WriteEio));
        let err = db.add_memory_edge("m2", "supersedes", "m1").unwrap_err();
        assert!(err.to_string().contains("injected"), "add_memory_edge must return the WAL error, got {err}");
        assert_eq!(db.stats().memory_edges, 0, "a failed add_memory_edge must store no edge");

        assert!(db.add_memory_edge("m2", "supersedes", "m1").unwrap());
        assert!(!db.add_memory_edge("m2", "supersedes", "m1").unwrap(), "an existing edge is not added again");
        drop(db);

        let reopened = TrajectEdgeDb::open_persistent(&db_path).unwrap();
        assert_eq!(reopened.stats().memory_edges, 1);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    // rollback of a multi-frame sync batch, in plaintext and encrypted WALs.
    // 1. A short write on the second frame, with wal_sync on: the rollback cuts every byte the
    //    batch wrote, so the WAL is byte-identical to before the call and the handle stays usable.
    // 2. Another writer appends right behind the first frame: the second frame trips the length
    //    fence, and the rollback cannot tell whose bytes follow, so it poisons the handle instead
    //    of cutting them. A poisoned handle refuses every later append.
    #[test]
    fn test_tra45_sync_batch_rollback_cuts_exact_bytes_or_poisons() {
        let dir = std::env::temp_dir().join(format!(
            "traject_edge_tra45_batch_rollback_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // One memory, one Merkle node and one span: three frames.
        let mut src = TrajectEdgeDb::new();
        src.ingest_messages(
            "t-batch",
            &[("user".to_string(), "batch rollback turn".to_string())],
            EdgeSpanMeta::default(),
        )
        .unwrap();
        src.remember("m-batch", "alice", "batch rollback memory", None, 100, 0.9)
            .unwrap();
        let delta = src.build_sync_delta(&HashSet::new(), 0);
        assert_eq!(
            (delta.memories.len(), delta.merkle_nodes.len(), delta.spans.len()),
            (1, 1, 1)
        );

        for key in [None, Some([0x45u8; 32])] {
            let mode = if key.is_some() { "enc" } else { "plain" };

            // 1. Short write on frame 2, wal_sync on.
            let db_path = dir.join(format!("cut_{mode}.tedge"));
            let wal_path = TrajectEdgeDb::wal_path_for(&db_path);
            let mut dst = open_tra45_peer(&db_path, key, true).unwrap();
            dst.remember("m-local", "bob", "acknowledged before the batch", None, 50, 0.5)
                .unwrap();
            let wal_before = fs::read(&wal_path).unwrap();
            set_wal_fault_after_writes(1, Some(WalFault::ShortWrite(7)));
            let err = dst.apply_sync_delta(&delta).unwrap_err();
            assert!(err.to_string().contains("injected"), "{mode}: {err}");
            assert_eq!(
                fs::read(&wal_path).unwrap(),
                wal_before,
                "{mode}: the WAL must be byte-identical to before the failed batch"
            );
            assert!(
                !dst.native_wal.as_ref().unwrap().wal_poisoned,
                "{mode}: a completed cut must not poison the handle"
            );
            let s = dst.stats();
            assert_eq!((s.spans, s.memories, s.merkle_nodes), (0, 1, 0), "{mode}");
            dst.remember("m-after", "bob", "acknowledged after the batch", None, 60, 0.5)
                .unwrap();
            drop(dst);
            let s = open_tra45_peer(&db_path, key, false).unwrap().stats();
            assert_eq!(
                (s.spans, s.memories, s.merkle_nodes),
                (0, 2, 0),
                "{mode}: only the acknowledged writes may replay"
            );

            // 2. A foreign append behind frame 1, then the length fence on frame 2.
            let db_path = dir.join(format!("poison_{mode}.tedge"));
            let wal_path = TrajectEdgeDb::wal_path_for(&db_path);
            let mut dst = open_tra45_peer(&db_path, key, true).unwrap();
            dst.remember("m-local", "bob", "acknowledged before the batch", None, 50, 0.5)
                .unwrap();
            let wal_before = fs::read(&wal_path).unwrap();
            set_next_wal_fault(Some(WalFault::ForeignAppend));
            let err = dst.apply_sync_delta(&delta).unwrap_err();
            assert!(
                matches!(err, DbError::InvalidArgument(ref m) if m.contains("WAL length mismatch")),
                "{mode}: expected the length fence, got {err:?}"
            );
            assert!(
                dst.native_wal.as_ref().unwrap().wal_poisoned,
                "{mode}: a batch that cannot be cut back must poison the handle"
            );
            let wal_after = fs::read(&wal_path).unwrap();
            assert!(
                wal_after.len() > wal_before.len()
                    && wal_after.starts_with(&wal_before)
                    && wal_after.ends_with(FOREIGN_WAL_BYTES),
                "{mode}: the rollback must not cut bytes another writer appended"
            );
            let s = dst.stats();
            assert_eq!(
                (s.spans, s.memories, s.merkle_nodes),
                (0, 1, 0),
                "{mode}: a failed batch must not change memory"
            );
            let refused = dst
                .remember("m-refused", "bob", "refused while poisoned", None, 70, 0.5)
                .unwrap_err();
            assert!(refused.to_string().contains("poisoned"), "{mode}: {refused}");
            assert_eq!(dst.stats().memories, 1, "{mode}");
            assert_eq!(fs::read(&wal_path).unwrap(), wal_after, "{mode}: poisoned handle appended");
            drop(dst);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    // a frame whose write fails and whose cut-back also fails poisons the handle. Later
    // appends are refused, so no acknowledged frame can follow the failed bytes, until a
    // checkpoint installs a snapshot and resets the WAL.
    #[test]
    fn test_tra45_failed_frame_cut_poisons_handle_until_checkpoint() {
        let dir = std::env::temp_dir().join(format!(
            "traject_edge_tra45_frame_poison_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        for key in [None, Some([0x46u8; 32])] {
            let mode = if key.is_some() { "enc" } else { "plain" };
            let db_path = dir.join(format!("frame_poison_{mode}.tedge"));
            let mut db = open_tra45_peer(&db_path, key, true).unwrap();
            let kept = db.put_blob(b"acknowledged before the fault").unwrap();
            let wal_path = db.native_wal.as_ref().unwrap().wal.path.clone();
            let wal_before = fs::read(&wal_path).unwrap();

            // A read-only descriptor fails the write and then the set_len that would cut it back.
            let read_only = fs::File::open(&wal_path).unwrap();
            let writable =
                std::mem::replace(&mut db.native_wal.as_mut().unwrap().file, read_only);
            assert!(db.put_blob(b"failed on a read-only WAL").is_err(), "{mode}");
            db.native_wal.as_mut().unwrap().file = writable;
            assert!(
                db.native_wal.as_ref().unwrap().wal_poisoned,
                "{mode}: a failed cut must poison the handle"
            );

            let refused = db.put_blob(b"refused while poisoned").unwrap_err();
            assert!(refused.to_string().contains("poisoned"), "{mode}: {refused}");
            assert_eq!(fs::read(&wal_path).unwrap(), wal_before, "{mode}: poisoned handle appended");
            assert!(db.get_blob(&hex_encode(&blake3::hash(b"failed on a read-only WAL"))).is_err());
            assert!(db.get_blob(&hex_encode(&blake3::hash(b"refused while poisoned"))).is_err());

            db.checkpoint().unwrap();
            assert!(
                !db.native_wal.as_ref().unwrap().wal_poisoned,
                "{mode}: a checkpoint must clear the poison"
            );
            let after = db.put_blob(b"acknowledged after the checkpoint").unwrap();
            drop(db);

            let reopened = open_tra45_peer(&db_path, key, false).unwrap();
            assert_eq!(reopened.get_blob(&kept).unwrap(), b"acknowledged before the fault");
            assert_eq!(reopened.get_blob(&after).unwrap(), b"acknowledged after the checkpoint");
            assert!(reopened.get_blob(&hex_encode(&blake3::hash(b"failed on a read-only WAL"))).is_err());
            assert!(reopened.get_blob(&hex_encode(&blake3::hash(b"refused while poisoned"))).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_apply_sync_delta_atomic_on_wal_fault_and_oversize_span() {
        let dir = std::env::temp_dir().join(format!(
            "traject_edge_sync_delta_wal_atomic_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Build a source delta containing a 2-turn span, a memory, and a memory edge.
        let mut src = TrajectEdgeDb::new();
        let shared_turns = vec![
            ("user".to_string(), "sync-shared-prefix-turn".to_string()),
            ("assistant".to_string(), "sync-reply-turn".to_string()),
        ];
        src.ingest_messages("t-sync", &shared_turns, EdgeSpanMeta::default())
            .unwrap();
        src.remember("m-sync-1", "alice", "synced memory content", None, 100, 0.9)
            .unwrap();
        src.add_memory_edge_checked("m-sync-1", "relates_to", "entity-x")
            .unwrap();
        let delta = src.build_sync_delta(&HashSet::new(), 0);

        let db_path = dir.join("dst.tedge");
        let mut dst = TrajectEdgeDb::open_persistent(&db_path).unwrap();

        // Inject WriteEio on the first WAL frame of the batch to prove first-frame rollback and
        // zero in-memory mutation. A fault on a later frame, after earlier frames of the batch
        // reached the file, is covered by
        // test_apply_sync_delta_fault_on_a_later_frame_cuts_the_whole_batch.
        let wal_path = TrajectEdgeDb::wal_path_for(&db_path);
        let wal_len_before = fs::metadata(&wal_path).unwrap().len();
        set_next_wal_fault(Some(WalFault::WriteEio));
        let err = dst.apply_sync_delta(&delta).unwrap_err();
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), wal_len_before);
        assert!(err.to_string().contains("injected"), "expected injected fault, got {err}");
        assert_eq!(dst.stats().spans, 0, "failed delta must not leave spans in memory");
        assert_eq!(dst.stats().merkle_nodes, 0, "failed delta must not leave Merkle nodes");
        assert_eq!(dst.stats().memories, 0, "failed delta must not leave memories");
        assert_eq!(dst.stats().memory_edges, 0, "failed delta must not leave edges");

        // Follow-up ingest_messages sharing the 2 turns + a 3rd turn must write full chain and reopen cleanly!
        let mut followup_turns = shared_turns.clone();
        followup_turns.push(("user".to_string(), "third turn after failed sync".to_string()));
        let res = dst
            .ingest_messages("t-followup", &followup_turns, EdgeSpanMeta::default())
            .unwrap();
        drop(dst);

        let reopened = TrajectEdgeDb::open_persistent(&db_path).expect("reopen after failed sync delta");
        assert_eq!(reopened.stats().spans, 1);
        // Nothing of the failed delta replays.
        assert_eq!(reopened.stats().memories, 0);
        assert_eq!(reopened.stats().memory_edges, 0);
        assert_eq!(
            reopened.reconstruct_conversation(&res.head_hash).unwrap(),
            followup_turns
        );
        drop(reopened);

        // Variant: compressible 33 MiB output_text inside sync delta must be rejected BEFORE any mutation.
        let mut src_huge = TrajectEdgeDb::new();
        src_huge
            .ingest_span(EdgeSpan {
                span_id: "sp-huge-sync".into(),
                trace_id: "tr-huge-sync".into(),
                messages: Some(shared_turns.clone()),
                output_text: Some("Z".repeat(33 << 20)),
                ..Default::default()
            })
            .unwrap();
        let huge_delta = src_huge.build_sync_delta(&HashSet::new(), 0);
        let huge_path = dir.join("dst_huge.tedge");
        let mut dst_huge = TrajectEdgeDb::open_persistent(&huge_path).unwrap();
        // The span is one page item; only its WAL frame, which carries the text, is oversize.
        assert!(!huge_delta.has_more, "the 33 MiB span must fit one sync page");
        let huge_err = dst_huge.apply_sync_delta(&huge_delta).unwrap_err();
        assert!(
            matches!(huge_err, DbError::PayloadTooLarge(ref m) if m == "WAL frame exceeds max"),
            "a 33 MiB span frame must be refused by the WAL frame cap, got {huge_err:?}"
        );
        assert_eq!(dst_huge.stats().spans, 0);
        assert_eq!(dst_huge.stats().merkle_nodes, 0);
        let ok_res = dst_huge
            .ingest_messages("t-ok", &followup_turns, EdgeSpanMeta::default())
            .unwrap();
        drop(dst_huge);
        let reopened_huge =
            TrajectEdgeDb::open_persistent(&huge_path).expect("reopen after huge sync delta");
        assert_eq!(reopened_huge.stats().spans, 1);
        assert_eq!(
            reopened_huge.reconstruct_conversation(&ok_res.head_hash).unwrap(),
            followup_turns
        );

        let _ = fs::remove_dir_all(&dir);
    }

    // a WAL fault on a later frame of a sync batch, after earlier frames of the same
    // batch reached the file, must cut the file back to its length before the batch and restore
    // the WAL counters, with memory unchanged, so nothing of the batch replays on reopen. Covers
    // an empty WAL (the cut removes the file header too) and a WAL that already holds a frame.
    #[test]
    fn test_apply_sync_delta_fault_on_a_later_frame_cuts_the_whole_batch() {
        let dir = std::env::temp_dir().join(format!(
            "traject_edge_sync_delta_nth_frame_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut src = TrajectEdgeDb::new();
        let turns = vec![
            ("user".to_string(), "nth-frame-turn".to_string()),
            ("assistant".to_string(), "nth-frame-reply".to_string()),
        ];
        src.ingest_messages("t-nth", &turns, EdgeSpanMeta::default())
            .unwrap();
        src.remember("m-nth-1", "alice", "first synced memory", None, 100, 0.9)
            .unwrap();
        src.remember("m-nth-2", "alice", "second synced memory", None, 110, 0.8)
            .unwrap();
        src.add_memory_edge_checked("m-nth-1", "relates_to", "m-nth-2")
            .unwrap();
        let delta = src.build_sync_delta(&HashSet::new(), 0);

        // The batch's frame count, read from a WAL-enabled in-memory control.
        let mut control = TrajectEdgeDb::new();
        control.enable_wal(true);
        control.set_wal_checkpoint_threshold(0);
        control.apply_sync_delta(&delta).unwrap();
        let synced = control.stats();
        let batch_frames = usize::try_from(control.wal_stats().wal_seq).unwrap();
        assert!(batch_frames >= 3, "sync batch logs {batch_frames} frames");

        for (fault_name, fault) in [
            ("short_write", WalFault::ShortWrite(7)),
            ("eio", WalFault::WriteEio),
            ("sync_data_error", WalFault::SyncDataError),
        ] {
            for logged_first in [false, true] {
                let local = usize::from(logged_first);
                for written in 1..batch_frames {
                    let tag = format!("{fault_name}/logged_first={logged_first}/written={written}");
                    let db_path = dir.join(format!("{fault_name}_{local}_{written}.tedge"));
                    let wal_path = TrajectEdgeDb::wal_path_for(&db_path);
                    let mut dst = TrajectEdgeDb::open_persistent(&db_path).unwrap();
                    if logged_first {
                        dst.remember("m-local", "bob", "logged before the batch", None, 50, 0.5)
                            .unwrap();
                    }
                    let wal_len = fs::metadata(&wal_path).unwrap().len();
                    let before = dst.wal_stats();
                    assert_eq!(wal_len, before.bytes_since_checkpoint, "{tag}");

                    // `written` frames of the batch reach the file, then the next write fails.
                    set_wal_fault_after_writes(written, Some(fault));
                    let err = dst.apply_sync_delta(&delta).unwrap_err();
                    assert!(err.to_string().contains("injected"), "{tag}: {err}");
                    assert_eq!(
                        fs::metadata(&wal_path).unwrap().len(),
                        wal_len,
                        "{tag}: WAL not cut back to its length before the batch"
                    );
                    let after = dst.wal_stats();
                    assert_eq!(
                        (after.wal_seq, after.frames_since_checkpoint, after.bytes_since_checkpoint),
                        (before.wal_seq, before.frames_since_checkpoint, before.bytes_since_checkpoint),
                        "{tag}: WAL counters not restored"
                    );
                    let s = dst.stats();
                    assert_eq!(
                        (s.spans, s.memories, s.memory_edges, s.merkle_nodes),
                        (0, local, 0, 0),
                        "{tag}: a failed batch must not change memory"
                    );
                    // The handle is not poisoned and appends where the batch started.
                    dst.remember("m-after", "bob", "logged after the failed batch", None, 60, 0.5)
                        .unwrap_or_else(|e| panic!("{tag}: write after the failed batch: {e}"));
                    drop(dst);

                    let mut reopened = TrajectEdgeDb::open_persistent(&db_path)
                        .unwrap_or_else(|e| panic!("{tag}: reopen after the failed batch: {e}"));
                    let s = reopened.stats();
                    assert_eq!(
                        (s.spans, s.memories, s.memory_edges, s.merkle_nodes),
                        (0, local + 1, 0, 0),
                        "{tag}: frames of the failed batch replayed"
                    );
                    assert_eq!(
                        reopened.wal_stats().recovered_frames,
                        before.frames_since_checkpoint + 1,
                        "{tag}"
                    );

                    // The same page applies in full afterwards and survives a reopen.
                    reopened.apply_sync_delta(&delta).unwrap();
                    drop(reopened);
                    let s = TrajectEdgeDb::open_persistent(&db_path).unwrap().stats();
                    assert_eq!(
                        (s.spans, s.memories, s.memory_edges, s.merkle_nodes),
                        (
                            synced.spans,
                            synced.memories + local + 1,
                            synced.memory_edges,
                            synced.merkle_nodes
                        ),
                        "{tag}: the retried page did not replay in full"
                    );
                }
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_plaintext_wal_snapshot_pairing_and_sequence_continuity() {
        // 1. Old snapshot (S1..S50) + newer post-checkpoint WAL (S101..S150) in level-2 pairing mode MUST FAIL CLOSED!
        let mut db = TrajectEdgeDb::new();
        db.set_edge_format_level(EDGE_FORMAT_LEVEL_WAL_PAIRING).unwrap();
        db.bind_wal_identity();
        db.enable_wal(true);
        for i in 1..=50u64 {
            db.ingest_span(EdgeSpan {
                span_id: format!("sp-{i}"),
                trace_id: "tr-pair".into(),
                name: "step".into(),
                timestamp_ms: i,
                ..Default::default()
            })
            .unwrap();
        }
        db.checkpoint().unwrap();
        let snap_50 = db.to_bytes().unwrap();

        for i in 51..=100u64 {
            db.ingest_span(EdgeSpan {
                span_id: format!("sp-{i}"),
                trace_id: "tr-pair".into(),
                name: "step".into(),
                timestamp_ms: i,
                ..Default::default()
            })
            .unwrap();
        }
        db.checkpoint().unwrap();
        let snap_100 = db.to_bytes().unwrap();

        for i in 101..=150u64 {
            db.ingest_span(EdgeSpan {
                span_id: format!("sp-{i}"),
                trace_id: "tr-pair".into(),
                name: "step".into(),
                timestamp_ms: i,
                ..Default::default()
            })
            .unwrap();
        }
        let wal_101_150 = db.export_wal_bytes().unwrap();
        assert_eq!(&wal_101_150[0..4], &EDGE_WAL_MAGIC);
        assert_eq!(wal_101_150[4], EDGE_WAL_VERSION_PAIRED);
        assert_eq!(&wal_101_150[5..9], &EDGE_WAL_PAIR_MAGIC);

        // Replaying post-checkpoint WAL onto older snap_50 must fail with Corruption and 0 mutations!
        let mut stale_probe = TrajectEdgeDb::from_bytes(&snap_50).unwrap();
        let err = stale_probe.apply_wal_bytes(&wal_101_150).unwrap_err();
        assert_eq!(err.error_code(), "ERR_CORRUPTION", "expected Corruption, got {err:?}");
        assert_eq!(stale_probe.stats().spans, 50);

        // Replaying the same WAL onto its exact matching snap_100 succeeds with all 150 spans!
        let mut matched = TrajectEdgeDb::from_bytes(&snap_100).unwrap();
        let rep = matched.apply_wal_bytes(&wal_101_150).unwrap();
        assert_eq!(rep.frames_replayed, 50);
        assert_eq!(matched.stats().spans, 150);

        // 2. Foreign x.tedge.wal beside y.tedge MUST FAIL CLOSED!
        let mut x = TrajectEdgeDb::new();
        x.set_edge_format_level(EDGE_FORMAT_LEVEL_WAL_PAIRING).unwrap();
        x.bind_wal_identity();
        x.enable_wal(true);
        for i in 1..=5u64 {
            x.ingest_span(EdgeSpan {
                span_id: format!("x-{i}"),
                trace_id: "tr-x".into(),
                name: "x".into(),
                timestamp_ms: i,
                ..Default::default()
            })
            .unwrap();
        }
        x.checkpoint().unwrap();
        for i in 6..=10u64 {
            x.ingest_span(EdgeSpan {
                span_id: format!("x-{i}"),
                trace_id: "tr-x".into(),
                name: "x".into(),
                timestamp_ms: i,
                ..Default::default()
            })
            .unwrap();
        }
        let x_wal = x.export_wal_bytes().unwrap();

        let mut y = TrajectEdgeDb::new();
        y.set_edge_format_level(EDGE_FORMAT_LEVEL_WAL_PAIRING).unwrap();
        y.bind_wal_identity();
        y.enable_wal(true);
        for i in 1..=5u64 {
            y.ingest_span(EdgeSpan {
                span_id: format!("y-{i}"),
                trace_id: "tr-y".into(),
                name: "y".into(),
                timestamp_ms: i,
                ..Default::default()
            })
            .unwrap();
        }
        y.checkpoint().unwrap();
        let y_snap = y.to_bytes().unwrap();

        let mut y_probe = TrajectEdgeDb::from_bytes(&y_snap).unwrap();
        let foreign_err = y_probe.apply_wal_bytes(&x_wal).unwrap_err();
        assert_eq!(
            foreign_err.error_code(),
            "ERR_CORRUPTION",
            "foreign WAL must fail closed, got {foreign_err:?}"
        );
        assert_eq!(y_probe.stats().spans, 5);

        // 3. Even a foreign WAL whose seqs <= y.checkpoint_wal_seq must fail closed!
        let mut x_fresh = TrajectEdgeDb::new();
        x_fresh.set_edge_format_level(EDGE_FORMAT_LEVEL_WAL_PAIRING).unwrap();
        x_fresh.bind_wal_identity();
        x_fresh.enable_wal(true);
        x_fresh
            .ingest_span(EdgeSpan {
                span_id: "x-low-1".into(),
                trace_id: "tr-x".into(),
                name: "x".into(),
                timestamp_ms: 1,
                ..Default::default()
            })
            .unwrap();
        let x_low_wal = x_fresh.export_wal_bytes().unwrap();
        let mut y_probe2 = TrajectEdgeDb::from_bytes(&y_snap).unwrap();
        let low_err = y_probe2.apply_wal_bytes(&x_low_wal).unwrap_err();
        assert_eq!(low_err.error_code(), "ERR_CORRUPTION", "{low_err:?}");

        // 4. Legacy unpaired plaintext WAL with a sequence gap (seq 1 then seq 3) fails closed atomically!
        let mut legacy_gap = Vec::new();
        legacy_gap.extend_from_slice(&EDGE_WAL_MAGIC);
        legacy_gap.push(EDGE_WAL_VERSION);
        let mut single_src = TrajectEdgeDb::new();
        single_src.enable_wal(true);
        let _ = single_src.put_blob(b"frame-1").unwrap();
        let _ = single_src.put_blob(b"frame-2").unwrap();
        let _ = single_src.put_blob(b"frame-3").unwrap();
        let full_wal = single_src.export_wal_bytes().unwrap();
        assert_eq!(full_wal[4], EDGE_WAL_VERSION);
        // Extract raw TDWF frames after TEDW\x01
        let mut off = 5;
        let mut frames = Vec::new();
        while off < full_wal.len() {
            let plen = u32::from_le_bytes(full_wal[off + 13..off + 17].try_into().unwrap()) as usize;
            let end = off + EDGE_WAL_FRAME_HEADER_BYTES + plen;
            frames.push(&full_wal[off..end]);
            off = end;
        }
        assert_eq!(frames.len(), 3);
        legacy_gap.extend_from_slice(frames[0]);
        legacy_gap.extend_from_slice(frames[2]); // skips seq 2!
        let mut gap_probe = TrajectEdgeDb::new();
        let gap_err = gap_probe.apply_wal_bytes(&legacy_gap).unwrap_err();
        assert_eq!(gap_err.error_code(), "ERR_CORRUPTION", "{gap_err:?}");
        assert_eq!(gap_probe.stats().blobs, 0, "atomic staging must not leak frame 1 on gap");

        // 5. Legacy unpaired TEDW\x01 WAL beside an identity-bound level-2 snapshot:
        //    - any LIVE frame (seq > checkpoint_wal_seq) MUST fail closed (ERR_CORRUPTION);
        //    - purely STALE frames (seq <= checkpoint_wal_seq, 0 live frames, e.g. upgrade path)
        //      succeed with 0 frames replayed.
        let mut legacy_stale = Vec::new();
        legacy_stale.extend_from_slice(&EDGE_WAL_MAGIC);
        legacy_stale.push(EDGE_WAL_VERSION);
        legacy_stale.extend_from_slice(frames[0]); // seq 1 <= y_snap ckpt 5
        let mut y_probe3 = TrajectEdgeDb::from_bytes(&y_snap).unwrap();
        let stale_rep = y_probe3.apply_wal_bytes(&legacy_stale).unwrap();
        assert_eq!(stale_rep.frames_replayed, 0);
        assert_eq!(y_probe3.stats().spans, 5);

        let mut empty_l2 = TrajectEdgeDb::new();
        empty_l2.bind_wal_identity();
        let empty_l2_snap = empty_l2.to_bytes().unwrap();
        let mut empty_l2_probe = TrajectEdgeDb::from_bytes(&empty_l2_snap).unwrap();
        let leg_live_err = empty_l2_probe.apply_wal_bytes(&legacy_stale).unwrap_err();
        assert_eq!(leg_live_err.error_code(), "ERR_CORRUPTION", "{leg_live_err:?}");

        let mut legacy_high = TrajectEdgeDb::new();
        legacy_high.enable_wal(true);
        for i in 1..=6u64 {
            let _ = legacy_high.put_blob(format!("hi-{i}").as_bytes()).unwrap();
        }
        let legacy_high_wal = legacy_high.export_wal_bytes().unwrap();
        let mut y_probe4 = TrajectEdgeDb::from_bytes(&y_snap).unwrap();
        let leg_high_err = y_probe4.apply_wal_bytes(&legacy_high_wal).unwrap_err();
        assert_eq!(leg_high_err.error_code(), "ERR_CORRUPTION", "{leg_high_err:?}");

        // 6. TDWP header disguised under TEDW\x01 must be rejected!
        let mut disguised = wal_101_150.clone();
        disguised[4] = EDGE_WAL_VERSION;
        let mut dis_probe = TrajectEdgeDb::from_bytes(&snap_100).unwrap();
        let dis_err = dis_probe.apply_wal_bytes(&disguised).unwrap_err();
        assert_eq!(dis_err.error_code(), "ERR_CORRUPTION", "{dis_err:?}");
    }

    #[test]
    fn test_default_level_snapshot_and_wal_stay_legacy_compatible() {
        let mut db = TrajectEdgeDb::new();
        assert_eq!(db.edge_format_level(), EDGE_FORMAT_LEVEL_DEFAULT);
        db.enable_wal(true);
        db.ingest_span(EdgeSpan {
            span_id: "l1-a".into(),
            trace_id: "tr-l1".into(),
            name: "step".into(),
            timestamp_ms: 1,
            ..Default::default()
        })
        .unwrap();
        let wal = db.export_wal_bytes().unwrap();
        assert_eq!(&wal[0..4], &EDGE_WAL_MAGIC);
        assert_eq!(wal[4], EDGE_WAL_VERSION);
        assert_ne!(wal.get(5..9), Some(EDGE_WAL_PAIR_MAGIC.as_slice()));

        // Mid-WAL snapshot without checkpoint + more WAL frames -> lossless replay!
        let snap_mid = db.to_bytes().unwrap();
        db.ingest_span(EdgeSpan {
            span_id: "l1-b".into(),
            trace_id: "tr-l1".into(),
            name: "step".into(),
            timestamp_ms: 2,
            ..Default::default()
        })
        .unwrap();
        let wal_ab = db.export_wal_bytes().unwrap();
        let mut replayed = TrajectEdgeDb::from_bytes(&snap_mid).unwrap();
        let rep = replayed.apply_wal_bytes(&wal_ab).unwrap();
        assert_eq!(rep.frames_replayed, 1);
        assert_eq!(replayed.stats().spans, 2);

        // Checkpoint at level 1 must NOT emit field 15 (trailing fields 12-14 stay omitted).
        db.checkpoint().unwrap();
        assert_eq!(db.edge_format_level(), EDGE_FORMAT_LEVEL_DEFAULT);
        let raw_after_ckpt = db.to_plaintext_raw(false, None).unwrap();
        assert_eq!(db.wal_pair.db_id, 0);
        assert!(!db.wal_pair.persist_db_id);
        let round = TrajectEdgeDb::from_bytes(&db.to_bytes().unwrap()).unwrap();
        assert_eq!(round.stats().spans, 2);
        assert_eq!(round.wal_pair.db_id, 0);
        assert_eq!(round.edge_format_level(), EDGE_FORMAT_LEVEL_DEFAULT);
        let _ = raw_after_ckpt;

        // Stale WAL from two checkpoints earlier with 0 live frames must succeed with 0 frames replayed.
        db.checkpoint().unwrap();
        let snap_2ckpt = db.to_bytes().unwrap();
        let mut stale2 = TrajectEdgeDb::from_bytes(&snap_2ckpt).unwrap();
        let srep = stale2.apply_wal_bytes(&wal_ab).unwrap();
        assert_eq!(srep.frames_replayed, 0);
        assert_eq!(stale2.stats().spans, 2);
    }

    #[test]
    fn test_level2_mid_wal_snapshot_multi_epoch_stale_and_unlogged_setters() {
        // 1. Mid-WAL snapshot without checkpoint followed by more WAL frames at level 2.
        let mut db = TrajectEdgeDb::new();
        db.bind_wal_identity();
        db.enable_wal(true);
        db.ingest_span(EdgeSpan {
            span_id: "m-a".into(),
            trace_id: "tr-m".into(),
            name: "a".into(),
            timestamp_ms: 1,
            ..Default::default()
        })
        .unwrap();
        let snap_mid = db.to_bytes().unwrap();
        db.ingest_span(EdgeSpan {
            span_id: "m-b".into(),
            trace_id: "tr-m".into(),
            name: "b".into(),
            timestamp_ms: 2,
            ..Default::default()
        })
        .unwrap();
        let wal_ab = db.export_wal_bytes().unwrap();
        let mut replayed = TrajectEdgeDb::from_bytes(&snap_mid).unwrap();
        let rep = replayed.apply_wal_bytes(&wal_ab).unwrap();
        assert_eq!(rep.frames_replayed, 1);
        assert_eq!(replayed.stats().spans, 2);

        // 2. WAL two checkpoint epochs behind with 0 live frames must succeed.
        db.checkpoint().unwrap();
        db.checkpoint().unwrap();
        let snap_2ckpt = db.to_bytes().unwrap();
        let mut stale2 = TrajectEdgeDb::from_bytes(&snap_2ckpt).unwrap();
        let srep = stale2.apply_wal_bytes(&wal_ab).unwrap();
        assert_eq!(srep.frames_replayed, 0);
        assert_eq!(stale2.stats().spans, 2);

        // 3. Unlogged config setters and zero timestamp_ms between open/checkpoint and first write.
        let mut cfg = TrajectEdgeDb::from_bytes(&snap_2ckpt).unwrap();
        cfg.enable_wal(true);
        cfg.set_store_exact_f32(true);
        cfg.set_max_sensor_frames(10);
        cfg.ingest_span(EdgeSpan {
            span_id: "m-c".into(),
            trace_id: "tr-m".into(),
            name: "c".into(),
            timestamp_ms: 0,
            ..Default::default()
        })
        .unwrap();
        let cfg_wal = cfg.export_wal_bytes().unwrap();
        let mut cfg_reopen = TrajectEdgeDb::from_bytes(&snap_2ckpt).unwrap();
        let crep = cfg_reopen.apply_wal_bytes(&cfg_wal).unwrap();
        assert_eq!(crep.frames_replayed, 1);
        assert_eq!(cfg_reopen.stats().spans, 3);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_native_plaintext_wal_rejects_foreign_and_stale_snapshot_pairs() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_edge_plain_pair_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let seed_level2 = |p: &Path| {
            let mut init = TrajectEdgeDb::new();
            init.bind_wal_identity();
            init.save_file(p).unwrap();
        };

        let x_snap = dir.join("x.tedge");
        let x_wal = TrajectEdgeDb::wal_path_for(&x_snap);
        let y_snap = dir.join("y.tedge");
        let y_wal = TrajectEdgeDb::wal_path_for(&y_snap);
        seed_level2(&x_snap);
        seed_level2(&y_snap);

        // Foreign WAL beside an empty persistent y.tedge must fail closed!
        {
            let mut x = TrajectEdgeDb::open_persistent(&x_snap).unwrap();
            x.ingest_span(EdgeSpan {
                span_id: "x-only-1".into(),
                trace_id: "tr-x".into(),
                name: "x".into(),
                timestamp_ms: 10,
                ..Default::default()
            })
            .unwrap();
        }
        {
            let _y = TrajectEdgeDb::open_persistent(&y_snap).unwrap();
        }
        let x_wal_bytes = fs::read(&x_wal).unwrap();
        assert_eq!(x_wal_bytes[4], EDGE_WAL_VERSION_PAIRED);
        fs::write(&y_wal, &x_wal_bytes).unwrap();
        let err_empty_y = TrajectEdgeDb::open_persistent(&y_snap).unwrap_err();
        assert_eq!(err_empty_y.error_code(), "ERR_CORRUPTION", "{err_empty_y:?}");
        assert_eq!(
            fs::read(&y_wal).unwrap(),
            x_wal_bytes,
            "rejected foreign WAL must not be truncated"
        );

        // Clear y.tedge.wal, populate & checkpoint y.tedge, then copy x.tedge.wal again -> still fails closed!
        fs::write(&y_wal, b"").unwrap();
        {
            let mut y = TrajectEdgeDb::open_persistent(&y_snap).unwrap();
            y.ingest_span(EdgeSpan {
                span_id: "y-1".into(),
                trace_id: "tr-y".into(),
                name: "y".into(),
                timestamp_ms: 20,
                ..Default::default()
            })
            .unwrap();
            y.checkpoint().unwrap();
        }
        fs::write(&y_wal, &x_wal_bytes).unwrap();
        let err_pop_y = TrajectEdgeDb::open_persistent(&y_snap).unwrap_err();
        assert_eq!(err_pop_y.error_code(), "ERR_CORRUPTION", "{err_pop_y:?}");

        // Older snapshot (S1..S50) + newer post-checkpoint WAL (S101..S150) on native open_persistent -> fails closed!
        let g_snap = dir.join("gap.tedge");
        let g_wal = TrajectEdgeDb::wal_path_for(&g_snap);
        seed_level2(&g_snap);
        let old_snap_bytes;
        let post_wal_bytes;
        {
            let mut g = TrajectEdgeDb::open_persistent(&g_snap).unwrap();
            for i in 1..=50u64 {
                g.ingest_span(EdgeSpan {
                    span_id: format!("g-{i}"),
                    trace_id: "tr-g".into(),
                    name: "g".into(),
                    timestamp_ms: i,
                    ..Default::default()
                })
                .unwrap();
            }
            g.checkpoint().unwrap();
            old_snap_bytes = fs::read(&g_snap).unwrap();

            for i in 51..=100u64 {
                g.ingest_span(EdgeSpan {
                    span_id: format!("g-{i}"),
                    trace_id: "tr-g".into(),
                    name: "g".into(),
                    timestamp_ms: i,
                    ..Default::default()
                })
                .unwrap();
            }
            g.checkpoint().unwrap();

            for i in 101..=150u64 {
                g.ingest_span(EdgeSpan {
                    span_id: format!("g-{i}"),
                    trace_id: "tr-g".into(),
                    name: "g".into(),
                    timestamp_ms: i,
                    ..Default::default()
                })
                .unwrap();
            }
            post_wal_bytes = fs::read(&g_wal).unwrap();
        }
        // Overwrite snapshot with older S1..S50 while leaving post-checkpoint WAL S101..S150
        fs::write(&g_snap, &old_snap_bytes).unwrap();
        let gap_err = TrajectEdgeDb::open_persistent(&g_snap).unwrap_err();
        assert_eq!(gap_err.error_code(), "ERR_CORRUPTION", "{gap_err:?}");
        assert_eq!(
            fs::read(&g_wal).unwrap(),
            post_wal_bytes,
            "rejected post-checkpoint WAL must not be truncated"
        );

        // Unlogged config setters between open and first write on native default level and level 2.
        for (name, level2) in [("setter-l1.tedge", false), ("setter-l2.tedge", true)] {
            let s_snap = dir.join(name);
            if level2 {
                seed_level2(&s_snap);
            }
            {
                let mut s = TrajectEdgeDb::open_persistent(&s_snap).unwrap();
                s.set_store_exact_f32(true);
                s.set_max_sensor_frames(10);
                s.ingest_span(EdgeSpan {
                    span_id: "s-1".into(),
                    trace_id: "tr-s".into(),
                    name: "s".into(),
                    timestamp_ms: 1,
                    ..Default::default()
                })
                .unwrap();
            }
            let reopened = TrajectEdgeDb::open_persistent(&s_snap).unwrap();
            assert_eq!(reopened.stats().spans, 1, "case {name}");
            assert_eq!(reopened.wal_stats().recovered_frames, 1, "case {name}");
        }

        // Native level-2 checkpoint -> post-checkpoint write -> reopen must succeed (no stale mid-WAL flag).
        let ck_snap = dir.join("l2-ckpt-write.tedge");
        seed_level2(&ck_snap);
        {
            let mut db = TrajectEdgeDb::open_persistent(&ck_snap).unwrap();
            db.ingest_span(EdgeSpan {
                span_id: "ck-1".into(),
                trace_id: "tr-ck".into(),
                name: "a".into(),
                timestamp_ms: 1,
                ..Default::default()
            })
            .unwrap();
            db.checkpoint().unwrap();
            db.ingest_span(EdgeSpan {
                span_id: "ck-2".into(),
                trace_id: "tr-ck".into(),
                name: "b".into(),
                timestamp_ms: 2,
                ..Default::default()
            })
            .unwrap();
        }
        {
            let mut reopened = TrajectEdgeDb::open_persistent(&ck_snap).unwrap();
            assert_eq!(reopened.stats().spans, 2);
            assert_eq!(reopened.wal_stats().recovered_frames, 1);
            reopened.checkpoint().unwrap();
            reopened
                .ingest_span(EdgeSpan {
                    span_id: "ck-3".into(),
                    trace_id: "tr-ck".into(),
                    name: "c".into(),
                    timestamp_ms: 3,
                    ..Default::default()
                })
                .unwrap();
        }
        {
            let reopened2 = TrajectEdgeDb::open_persistent(&ck_snap).unwrap();
            assert_eq!(reopened2.stats().spans, 3);
            assert_eq!(reopened2.wal_stats().recovered_frames, 1);
        }

        // Default level-1 open_persistent on a new path keeps legacy TEDG (no field 15) and TEDW\x01 WAL,
        // while level-2 WAL uses TEDW\x02 so older readers fail closed before truncating.
        let v1_snap = dir.join("v1-compat.tedge");
        let v1_wal = TrajectEdgeDb::wal_path_for(&v1_snap);
        {
            let mut db = TrajectEdgeDb::open_persistent(&v1_snap).unwrap();
            assert_eq!(db.edge_format_level(), EDGE_FORMAT_LEVEL_DEFAULT);
            db.ingest_span(EdgeSpan {
                span_id: "v1-1".into(),
                trace_id: "tr-v1".into(),
                name: "s".into(),
                timestamp_ms: 1,
                ..Default::default()
            })
            .unwrap();
            let wal_bytes = fs::read(&v1_wal).unwrap();
            assert_eq!(&wal_bytes[0..4], &EDGE_WAL_MAGIC);
            assert_eq!(wal_bytes[4], EDGE_WAL_VERSION);
            assert_eq!(wal_bytes.get(5..9), Some(EDGE_WAL_FRAME_MAGIC.as_slice()));
            db.checkpoint().unwrap();
            assert_eq!(db.edge_format_level(), EDGE_FORMAT_LEVEL_DEFAULT);
        }
        let v1_snap_bytes = fs::read(&v1_snap).unwrap();
        let v1_dec = TrajectEdgeDb::from_bytes(&v1_snap_bytes).unwrap();
        assert_eq!(v1_dec.stats().spans, 1);
        assert_eq!(v1_dec.edge_format_level(), EDGE_FORMAT_LEVEL_DEFAULT);
        assert_eq!(v1_dec.wal_pair.db_id, 0);
        assert!(!v1_dec.wal_pair.persist_db_id);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_level2_mid_wal_reopen_new_wal_and_v112_upgrade_paths() {
        // 1. Mid-WAL snapshot -> reopen with no live WAL -> write new frame -> reopen must succeed!
        let mut db = TrajectEdgeDb::new();
        db.bind_wal_identity();
        db.enable_wal(true);
        db.ingest_span(EdgeSpan {
            span_id: "mid-1".into(),
            trace_id: "tr-mid2".into(),
            name: "a".into(),
            timestamp_ms: 1,
            ..Default::default()
        })
        .unwrap();
        let snap_mid = db.to_bytes().unwrap();

        let mut reopened = TrajectEdgeDb::from_bytes(&snap_mid).unwrap();
        reopened.enable_wal(true);
        reopened.set_store_exact_f32(true);
        reopened
            .ingest_span(EdgeSpan {
                span_id: "mid-2".into(),
                trace_id: "tr-mid2".into(),
                name: "b".into(),
                timestamp_ms: 2,
                ..Default::default()
            })
            .unwrap();
        let wal_b = reopened.export_wal_bytes().unwrap();
        assert_eq!(wal_b[4], EDGE_WAL_VERSION_PAIRED);

        let mut reopened2 = TrajectEdgeDb::from_bytes(&snap_mid).unwrap();
        let rep2 = reopened2.apply_wal_bytes(&wal_b).unwrap();
        assert_eq!(rep2.frames_replayed, 1);
        assert_eq!(reopened2.stats().spans, 2);

        // Chained mid-WAL snapshot after replaying the new WAL -> write C -> reopen must also succeed!
        reopened2.enable_wal(true);
        let snap_mid2 = reopened2.to_bytes().unwrap();
        reopened2
            .ingest_span(EdgeSpan {
                span_id: "mid-3".into(),
                trace_id: "tr-mid2".into(),
                name: "c".into(),
                timestamp_ms: 3,
                ..Default::default()
            })
            .unwrap();
        let wal_bc = reopened2.export_wal_bytes().unwrap();
        let mut reopened3 = TrajectEdgeDb::from_bytes(&snap_mid2).unwrap();
        let rep3 = reopened3.apply_wal_bytes(&wal_bc).unwrap();
        assert_eq!(rep3.frames_replayed, 1);
        assert_eq!(reopened3.stats().spans, 3);

        // 2. Legacy v1.12.0 level-1 DB with pending TEDW\x01 WAL upgraded via bind_wal_identity():
        let mut legacy = TrajectEdgeDb::new();
        legacy.enable_wal(true);
        let snap_v1 = legacy.to_bytes().unwrap();
        legacy
            .ingest_span(EdgeSpan {
                span_id: "upg-a".into(),
                trace_id: "tr-upg".into(),
                name: "a".into(),
                timestamp_ms: 10,
                ..Default::default()
            })
            .unwrap();
        let wal_v1 = legacy.export_wal_bytes().unwrap();
        assert_eq!(wal_v1[4], EDGE_WAL_VERSION);

        // 2a. Open v1.12.0 snap+WAL -> bind_wal_identity -> saveToOpfs (no checkpoint, old TEDW\x01 WAL on disk) -> reopen!
        let mut upg_a = TrajectEdgeDb::from_bytes(&snap_v1).unwrap();
        assert_eq!(upg_a.apply_wal_bytes(&wal_v1).unwrap().frames_replayed, 1);
        upg_a.enable_wal(true);
        upg_a.bind_wal_identity();
        let snap_v2_a = upg_a.to_bytes().unwrap();
        let mut reopen_a = TrajectEdgeDb::from_bytes(&snap_v2_a).unwrap();
        let rep_a = reopen_a.apply_wal_bytes(&wal_v1).unwrap();
        assert_eq!(rep_a.frames_replayed, 0);
        assert_eq!(reopen_a.stats().spans, 1);
        // Subsequent write after reopening upgraded snapshot -> reopen must succeed!
        reopen_a.enable_wal(true);
        reopen_a
            .ingest_span(EdgeSpan {
                span_id: "upg-b".into(),
                trace_id: "tr-upg".into(),
                name: "b".into(),
                timestamp_ms: 20,
                ..Default::default()
            })
            .unwrap();
        let wal_v2_a = reopen_a.export_wal_bytes().unwrap();
        assert_eq!(wal_v2_a[4], EDGE_WAL_VERSION_PAIRED);
        let mut reopen_a2 = TrajectEdgeDb::from_bytes(&snap_v2_a).unwrap();
        assert_eq!(reopen_a2.apply_wal_bytes(&wal_v2_a).unwrap().frames_replayed, 1);
        assert_eq!(reopen_a2.stats().spans, 2);

        // 2b. Open v1.12.0 snap+WAL -> bind_wal_identity -> saveToOpfs -> write B -> saveWalToOpfs -> reopen!
        upg_a
            .ingest_span(EdgeSpan {
                span_id: "upg-b2".into(),
                trace_id: "tr-upg".into(),
                name: "b2".into(),
                timestamp_ms: 21,
                ..Default::default()
            })
            .unwrap();
        let wal_v2_b = upg_a.export_wal_bytes().unwrap();
        assert_eq!(wal_v2_b[4], EDGE_WAL_VERSION_PAIRED);
        let mut reopen_b = TrajectEdgeDb::from_bytes(&snap_v2_a).unwrap();
        assert_eq!(reopen_b.apply_wal_bytes(&wal_v2_b).unwrap().frames_replayed, 1);
        assert_eq!(reopen_b.stats().spans, 2);

        // 2c. Open v1.12.0 snap+WAL -> bind_wal_identity -> write B -> saveWalToOpfs (keep snap_v1 on disk) -> reopen!
        let mut reopen_c = TrajectEdgeDb::from_bytes(&snap_v1).unwrap();
        assert_eq!(reopen_c.apply_wal_bytes(&wal_v2_b).unwrap().frames_replayed, 2);
        assert_eq!(reopen_c.stats().spans, 2);
    }

    /// Independent v1.12.0 wire-contract parser for plaintext `.tedge` snapshots (sections 0..=14,
    /// rejecting any trailing field-15 bytes) and `.tedge.wal` streams (`TEDW\x01` + `TDWF` only,
    /// rejecting `TEDW\x02` before reading or truncating frames).
    fn v112_parse_plaintext_snapshot(bytes: &[u8]) -> Result<()> {
        if bytes.len() < 14 || bytes[0..4] != EDGE_MAGIC {
            return Err(corrupt("invalid .tedge magic bytes"));
        }
        let version = bytes[4];
        if version != 1 && version != EDGE_VERSION {
            return Err(corrupt("unsupported .tedge format version"));
        }
        let flags = bytes[5];
        let raw_len = le_u32(bytes, 6) as usize;
        let stored_crc = le_u32(bytes, 10);
        let payload = &bytes[14..];
        if crc32c(payload) != stored_crc {
            return Err(corrupt("snapshot CRC32C checksum mismatch"));
        }
        let owned;
        let raw: &[u8] = if flags & EDGE_FLAG_LZ4 != 0 {
            owned = lz4::decompress(payload)?;
            if owned.len() != raw_len {
                return Err(corrupt("decompressed length mismatch"));
            }
            &owned
        } else {
            if payload.len() != raw_len {
                return Err(corrupt("uncompressed length mismatch"));
            }
            payload
        };
        let mut pos = 0usize;
        // 0. Header counters
        let _ = v_dec(raw, &mut pos)?; // next_seq
        let _ = read_u8(raw, &mut pos)?; // store_exact_f32
        for _ in 0..8 {
            let _ = v_dec(raw, &mut pos)?;
        }
        // 1. StringPool
        let str_count = read_count(raw, &mut pos)?;
        let _ = v_dec(raw, &mut pos)?;
        let _ = v_dec(raw, &mut pos)?;
        for _ in 0..str_count {
            let _ = read_str(raw, &mut pos)?;
        }
        // 2. ChunkPool
        let _ = v_dec(raw, &mut pos)?;
        let _ = v_dec(raw, &mut pos)?;
        let chunk_count = read_count(raw, &mut pos)?;
        for _ in 0..chunk_count {
            let _ = read_hash(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_bytes(raw, &mut pos)?;
        }
        let blob_count = read_count(raw, &mut pos)?;
        for _ in 0..blob_count {
            let _ = read_hash(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let ch_cnt = read_count(raw, &mut pos)?;
            for _ in 0..ch_cnt {
                let _ = read_hash(raw, &mut pos)?;
            }
        }
        // 3. VectorPool
        let _ = v_dec(raw, &mut pos)?;
        let _ = v_dec(raw, &mut pos)?;
        let vp_count = read_count(raw, &mut pos)?;
        for _ in 0..vp_count {
            let _ = read_hash(raw, &mut pos)?;
            let dim = v_dec(raw, &mut pos)? as usize;
            let _ = read_f32(raw, &mut pos)?;
            let _ = read_f32(raw, &mut pos)?;
            let _ = read_f32(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_bytes(raw, &mut pos)?;
            let sb_len = read_count(raw, &mut pos)?;
            for _ in 0..sb_len {
                let _ = read_u64_le(raw, &mut pos)?;
            }
            if read_u8(raw, &mut pos)? != 0 {
                for _ in 0..dim {
                    let _ = read_f32(raw, &mut pos)?;
                }
            }
        }
        // 4. Merkle nodes
        let mn_count = read_count(raw, &mut pos)?;
        for _ in 0..mn_count {
            let _ = read_hash(raw, &mut pos)?;
            let _ = read_opt_hash(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_hash(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
        }
        // 5. Cache-bust cliffs & trace_last_kv
        let cliff_count = read_count(raw, &mut pos)?;
        for _ in 0..cliff_count {
            let _ = read_str(raw, &mut pos)?;
            let _ = read_str(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_f64(raw, &mut pos)?;
            let _ = read_f64(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
        }
        let kv_count = read_count(raw, &mut pos)?;
        for _ in 0..kv_count {
            let _ = read_str(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_f64(raw, &mut pos)?;
        }
        // 6. Spans
        let span_count = read_count(raw, &mut pos)?;
        for _ in 0..span_count {
            let _ = read_str(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_opt_str(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_opt_u32(raw, &mut pos)?;
            let _ = read_opt_u32(raw, &mut pos)?;
            let _ = read_opt_hash(raw, &mut pos)?;
            let _ = read_opt_hash(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_opt_hash(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_f64(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_f64(raw, &mut pos)?;
            let _ = read_opt_hash(raw, &mut pos)?;
            let _ = read_opt_hash(raw, &mut pos)?;
            let _ = read_opt_hash(raw, &mut pos)?;
        }
        // 7. Vectors
        let vec_count = read_count(raw, &mut pos)?;
        for _ in 0..vec_count {
            let _ = read_str(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_hash(raw, &mut pos)?;
            let _ = read_opt_hash(raw, &mut pos)?;
            let _ = read_opt_hash(raw, &mut pos)?;
        }
        // 8. Memories & edges
        let mem_count = read_count(raw, &mut pos)?;
        for _ in 0..mem_count {
            let _ = read_str(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_hash(raw, &mut pos)?;
            let _ = read_opt_hash(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            if read_u8(raw, &mut pos)? != 0 {
                let _ = v_dec(raw, &mut pos)?;
            }
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_f32(raw, &mut pos)?;
        }
        let edge_count = read_count(raw, &mut pos)?;
        for _ in 0..edge_count {
            let _ = read_str(raw, &mut pos)?;
            let _ = v_dec(raw, &mut pos)?;
            let _ = read_str(raw, &mut pos)?;
        }
        // 9. Frames
        let frame_count = read_count(raw, &mut pos)?;
        for _ in 0..frame_count {
            let _ = read_hash(raw, &mut pos)?;
            for _ in 0..4 {
                let _ = v_dec(raw, &mut pos)?;
            }
            match read_u8(raw, &mut pos)? {
                0 => {
                    let _ = read_hash(raw, &mut pos)?;
                }
                1 => {
                    let _ = read_hash(raw, &mut pos)?;
                    let _ = read_hash(raw, &mut pos)?;
                    let _ = v_dec(raw, &mut pos)?;
                }
                _ => return Err(corrupt("unknown frame encoding")),
            }
        }
        // 10. Sensor frames
        let sf_count = read_count(raw, &mut pos)?;
        for _ in 0..sf_count {
            for _ in 0..4 {
                let _ = v_dec(raw, &mut pos)?;
            }
            let _ = read_u8(raw, &mut pos)?;
            let _ = read_f32(raw, &mut pos)?;
            let _ = read_f32(raw, &mut pos)?;
            let _ = read_f32(raw, &mut pos)?;
            let _ = read_bytes(raw, &mut pos)?;
        }
        // 11..=14. Exact v1.12.0 tail (NO field 15)
        if version >= 2 {
            let _ = v_dec(raw, &mut pos)?; // 11. checkpoint_wal_seq
            if pos < raw.len() {
                let _ = v_dec(raw, &mut pos)?; // 12. wal_encryption_epoch
            }
            if pos < raw.len() {
                let tecl_len = usize::try_from(v_dec(raw, &mut pos)?)
                    .map_err(|_| corrupt("TECL length exceeds usize"))?;
                let _ = read_exact_slice(raw, &mut pos, tecl_len)?; // 13. compaction_ledger
            }
            if pos < raw.len() {
                let rec_len = usize::try_from(v_dec(raw, &mut pos)?)
                    .map_err(|_| corrupt("invalid recorder length"))?;
                let _ = read_exact_slice(raw, &mut pos, rec_len)?; // 14. flight_recorder
            }
        }
        if pos != raw.len() {
            return Err(corrupt("trailing unexpected bytes in .tedge snapshot"));
        }
        Ok(())
    }

    fn v112_parse_wal(bytes: &[u8]) -> Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if bytes.len() < 5 || bytes[0..4] != EDGE_WAL_MAGIC {
            return Err(corrupt("invalid .tedge.wal magic bytes"));
        }
        if bytes[4] != EDGE_WAL_VERSION {
            return Err(corrupt("unsupported .tedge.wal version"));
        }
        let mut pos = 5usize;
        let mut frames = 0usize;
        while pos < bytes.len() {
            if bytes.len() - pos < EDGE_WAL_FRAME_HEADER_BYTES
                || bytes[pos..pos + 4] != EDGE_WAL_FRAME_MAGIC
            {
                return Err(corrupt("unexpected WAL frame magic"));
            }
            let payload_len = le_u32(bytes, pos + 13) as usize;
            let stored_crc = le_u32(bytes, pos + 17);
            let payload_start = pos + EDGE_WAL_FRAME_HEADER_BYTES;
            let frame_end = payload_start + payload_len;
            if frame_end > bytes.len() {
                return Err(corrupt("truncated WAL frame"));
            }
            let mut crc_buf = Vec::with_capacity(13 + payload_len);
            crc_buf.extend_from_slice(&bytes[pos + 4..pos + 17]);
            crc_buf.extend_from_slice(&bytes[payload_start..frame_end]);
            if crc32c(&crc_buf) != stored_crc {
                return Err(corrupt("WAL frame CRC mismatch"));
            }
            frames += 1;
            pos = frame_end;
        }
        Ok(frames)
    }

    #[test]
    fn test_v112_old_reader_wire_compatibility_and_fail_closed_on_level2() {
        // 1. Default level-1 snapshots (fresh, mid-WAL, post-checkpoint) + TEDW\x01 WAL
        //    MUST be 100% readable by an older v1.12.0 reader with zero field-15 bytes.
        let mut l1 = TrajectEdgeDb::new();
        l1.enable_wal(true);
        v112_parse_plaintext_snapshot(&l1.to_bytes().unwrap())
            .expect("v1.12.0 reader must accept fresh level-1 snapshot");
        l1.ingest_span(EdgeSpan {
            span_id: "compat-1".into(),
            trace_id: "tr-compat".into(),
            name: "s".into(),
            timestamp_ms: 1,
            ..Default::default()
        })
        .unwrap();
        let l1_mid_snap = l1.to_bytes().unwrap();
        let l1_wal = l1.export_wal_bytes().unwrap();
        v112_parse_plaintext_snapshot(&l1_mid_snap)
            .expect("v1.12.0 reader must accept mid-WAL level-1 snapshot");
        assert_eq!(
            v112_parse_wal(&l1_wal).expect("v1.12.0 reader must accept level-1 TEDW\\x01 WAL"),
            1
        );
        l1.checkpoint().unwrap();
        let l1_ckpt_snap = l1.to_bytes().unwrap();
        v112_parse_plaintext_snapshot(&l1_ckpt_snap)
            .expect("v1.12.0 reader must accept post-checkpoint level-1 snapshot");

        // 2. Opt-in level-2 snapshots (both post-checkpoint and mid-WAL) and TEDW\x02 WAL
        //    MUST fail closed on an older v1.12.0 reader (never silently dropping frames).
        let mut l2 = TrajectEdgeDb::new();
        l2.bind_wal_identity();
        l2.enable_wal(true);
        let l2_ckpt_snap = l2.to_bytes().unwrap();
        let snap_err = v112_parse_plaintext_snapshot(&l2_ckpt_snap).unwrap_err();
        assert_eq!(snap_err.error_code(), "ERR_CORRUPTION", "{snap_err:?}");
        assert!(
            snap_err.to_string().contains("trailing unexpected bytes"),
            "v1.12.0 reader must fail closed on level-2 snapshot field 15: {snap_err}"
        );

        l2.ingest_span(EdgeSpan {
            span_id: "compat-2".into(),
            trace_id: "tr-compat".into(),
            name: "s2".into(),
            timestamp_ms: 2,
            ..Default::default()
        })
        .unwrap();
        let l2_mid_snap = l2.to_bytes().unwrap();
        let mid_err = v112_parse_plaintext_snapshot(&l2_mid_snap).unwrap_err();
        assert_eq!(mid_err.error_code(), "ERR_CORRUPTION", "{mid_err:?}");
        assert!(
            mid_err.to_string().contains("trailing unexpected bytes"),
            "v1.12.0 reader must fail closed on mid-WAL level-2 snapshot: {mid_err}"
        );

        let l2_wal = l2.export_wal_bytes().unwrap();
        let wal_err = v112_parse_wal(&l2_wal).unwrap_err();
        assert_eq!(wal_err.error_code(), "ERR_CORRUPTION", "{wal_err:?}");
        assert!(
            wal_err.to_string().contains("unsupported .tedge.wal version"),
            "v1.12.0 reader must fail closed on TEDW\\x02 before frame replay/truncation: {wal_err}"
        );

        // 3. Native default open_persistent() stays v1.12.0-readable across writes and checkpoints.
        #[cfg(not(target_arch = "wasm32"))]
        {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_v112_compat_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let snap_path = dir.join("legacy.tedge");
            let wal_path = TrajectEdgeDb::wal_path_for(&snap_path);
            {
                let mut db = TrajectEdgeDb::open_persistent(&snap_path).unwrap();
                db.ingest_span(EdgeSpan {
                    span_id: "nat-1".into(),
                    trace_id: "tr-nat".into(),
                    name: "s".into(),
                    timestamp_ms: 10,
                    ..Default::default()
                })
                .unwrap();
                let wal_bytes = fs::read(&wal_path).unwrap();
                assert_eq!(
                    v112_parse_wal(&wal_bytes)
                        .expect("v1.12.0 reader must accept native default WAL"),
                    1
                );
                db.checkpoint().unwrap();
            }
            let snap_bytes = fs::read(&snap_path).unwrap();
            v112_parse_plaintext_snapshot(&snap_bytes)
                .expect("v1.12.0 reader must accept native default checkpoint snapshot");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn edge_sql_grouped_orderby_resolves_aliased_aggregates_and_columns() {
        let mut db = TrajectEdgeDb::new();
        // Alphabetically: "alpha" (1 span, avg 50ms), "mid" (2 spans, avg 300ms),
        // "zeta" (4 spans, avg 100ms). Group-key order would wrongly pick "alpha".
        let rows: &[(&str, f64)] = &[
            ("alpha", 50.0),
            ("mid", 300.0),
            ("mid", 300.0),
            ("zeta", 100.0),
            ("zeta", 100.0),
            ("zeta", 100.0),
            ("zeta", 100.0),
        ];
        for (i, &(model, latency_ms)) in rows.iter().enumerate() {
            db.ingest_span(EdgeSpan {
                span_id: format!("sp-{i}"),
                trace_id: "tr-ord".into(),
                name: "gen".into(),
                kind: "llm".into(),
                model: Some(model.into()),
                latency_ms,
                timestamp_ms: 1_000 + i as u64,
                ..Default::default()
            })
            .unwrap();
        }

        let by_count = db
            .query_sql(
                "SELECT model, COUNT(*) AS n FROM spans GROUP BY model ORDER BY COUNT(*) DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(by_count.rows.len(), 1);
        assert_eq!(by_count.rows[0][0].as_str(), Some("zeta"));
        assert_eq!(by_count.rows[0][1].as_i64(), Some(4));

        let by_avg = db
            .query_sql(
                "SELECT model, AVG(latency_ms) AS avg_ms FROM spans GROUP BY model ORDER BY AVG(latency_ms) DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(by_avg.rows.len(), 1);
        assert_eq!(by_avg.rows[0][0].as_str(), Some("mid"));
        assert_eq!(by_avg.rows[0][1].as_f64(), Some(300.0));

        let by_source_col = db
            .query_sql(
                "SELECT model AS m, COUNT(*) AS n FROM spans GROUP BY model ORDER BY model DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(by_source_col.columns, vec!["m".to_string(), "n".to_string()]);
        assert_eq!(by_source_col.rows.len(), 1);
        assert_eq!(by_source_col.rows[0][0].as_str(), Some("zeta"));
        assert_eq!(by_source_col.rows[0][1].as_i64(), Some(4));

        let by_alias = db
            .query_sql(
                "SELECT model, COUNT(*) AS n FROM spans GROUP BY model ORDER BY n DESC LIMIT 1",
            )
            .unwrap();
        assert_eq!(by_alias.rows[0][0].as_str(), Some("zeta"));

        let unprojected_agg = db
            .query_sql("SELECT model FROM spans GROUP BY model ORDER BY COUNT(*) DESC LIMIT 1")
            .unwrap();
        assert_eq!(unprojected_agg.rows[0][0].as_str(), Some("zeta"));

        let unprojected_group = db
            .query_sql("SELECT COUNT(*) AS n FROM spans GROUP BY model ORDER BY model DESC LIMIT 1")
            .unwrap();
        assert_eq!(unprojected_group.rows[0][0].as_i64(), Some(4));

        // Unresolvable non-grouped ORDER BY key must error, never silently keep group-key order.
        assert!(
            db.query_sql(
                "SELECT model, COUNT(*) AS n FROM spans GROUP BY model ORDER BY latency_ms DESC LIMIT 1"
            )
            .is_err()
        );
        assert!(
            db.query_sql(
                "SELECT model, COUNT(*) AS n FROM spans GROUP BY model ORDER BY nonexistent DESC LIMIT 1"
            )
            .is_err()
        );
        assert!(
            db.query_sql("SELECT model FROM spans ORDER BY COUNT(*) DESC LIMIT 1")
                .is_err()
        );
    }

    #[test]
    fn edge_recall_text_survives_many_invalidated_versions_and_as_of_history() {
        for stale_count in [32usize, 40, 210] {
            let mut db = TrajectEdgeDb::new();
            for i in 0..stale_count {
                let id = format!("mem-old-{i:04}");
                let valid_from = (i as u64) * 1_000;
                let valid_until = valid_from + 1_000;
                // Shorter text gives invalidated entries higher BM25 scores than the longer active one.
                db.remember(
                    &id,
                    "u1",
                    "aurora deployment token",
                    Some(vec![1.0, 0.0, 0.0, 0.0]),
                    valid_from,
                    0.5,
                )
                .unwrap();
                db.invalidate_memory(&id, valid_until).unwrap();
            }
            let active_from = (stale_count as u64) * 1_000;
            db.remember(
                "mem-active",
                "u1",
                "aurora deployment token with additional active metadata context payload",
                Some(vec![0.0, 1.0, 0.0, 0.0]),
                active_from,
                0.9,
            )
            .unwrap();

            // Active text recall must still find the valid memory past 32/40/210 stale versions.
            let active_hits = db.recall_memory("u1", "aurora deployment token", None, None, 5);
            assert_eq!(
                active_hits.len(),
                1,
                "stale_count={stale_count}: expected active memory to be recalled"
            );
            assert_eq!(active_hits[0].id, "mem-active");

            // Historical `as_of_ms` recall must find the version valid at that timestamp.
            let target_idx = stale_count / 2;
            let as_of = (target_idx as u64) * 1_000 + 500;
            let hist_hits = db.recall_memory("u1", "aurora deployment token", None, Some(as_of), 5);
            assert_eq!(
                hist_hits.len(),
                1,
                "stale_count={stale_count}: expected historical as_of_ms memory to be recalled"
            );
            assert_eq!(hist_hits[0].id, format!("mem-old-{target_idx:04}"));

            // Empty-query and vector-only recall remain intact.
            let empty_hits = db.recall_memory("u1", "", None, None, 5);
            assert_eq!(empty_hits.len(), 1);
            assert_eq!(empty_hits[0].id, "mem-active");

            let vec_hits = db.recall_memory("u1", "", Some(&[0.0, 1.0, 0.0, 0.0]), None, 5);
            assert_eq!(vec_hits.len(), 1);
            assert_eq!(vec_hits[0].id, "mem-active");
        }
    }

    #[test]
    fn bool_number_edge() {
        let mut db = TrajectEdgeDb::new();
        for (i, (ok, n)) in [(1, (true, 1i64)), (2, (false, 0i64))] {
            let mut attrs = BTreeMap::new();
            attrs.insert("ok".into(), JsonValue::Bool(ok));
            attrs.insert("n".into(), JsonValue::Int(n));
            db.ingest_span(EdgeSpan {
                span_id: format!("sp-bool-{i}"),
                trace_id: "tr-bool".into(),
                name: "step".into(),
                kind: "llm".into(),
                timestamp_ms: 1_000 + i as u64,
                attrs,
                ..Default::default()
            })
            .unwrap();
        }
        let eq1 = db
            .query_sql("SELECT COUNT(*) FROM spans WHERE attrs.ok = 1")
            .unwrap();
        assert_eq!(eq1.rows, vec![vec![JsonValue::Int(1)]], "edge attrs.ok = 1");

        let ne1 = db
            .query_sql("SELECT COUNT(*) FROM spans WHERE attrs.ok != 1")
            .unwrap();
        assert_eq!(ne1.rows, vec![vec![JsonValue::Int(1)]], "edge attrs.ok != 1");

        let gt0 = db
            .query_sql("SELECT COUNT(*) FROM spans WHERE attrs.ok > 0")
            .unwrap();
        assert_eq!(gt0.rows, vec![vec![JsonValue::Int(1)]], "edge attrs.ok > 0");

        let num_eq_true = db
            .query_sql("SELECT COUNT(*) FROM spans WHERE attrs.n = true")
            .unwrap();
        assert_eq!(
            num_eq_true.rows,
            vec![vec![JsonValue::Int(0)]],
            "edge numeric attrs.n = true must stay non-coercing"
        );
        let num_eq_false = db
            .query_sql("SELECT COUNT(*) FROM spans WHERE attrs.n = false")
            .unwrap();
        assert_eq!(
            num_eq_false.rows,
            vec![vec![JsonValue::Int(0)]],
            "edge numeric attrs.n = false must stay non-coercing"
        );
        let num_ne_true = db
            .query_sql("SELECT COUNT(*) FROM spans WHERE attrs.n != true")
            .unwrap();
        assert_eq!(
            num_ne_true.rows,
            vec![vec![JsonValue::Int(2)]],
            "edge numeric attrs.n != true must keep both spans"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn wal_write_and_sync(f: &mut fs::File, buf: &[u8], wal_sync: bool) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(fault) = take_next_wal_fault() {
        match fault {
            WalFault::ShortWrite(n) => {
                let partial = n.min(buf.len());
                if partial > 0 {
                    f.write_all(&buf[..partial])?;
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "injected WAL short write",
                ));
            }
            WalFault::WriteEio => {
                return Err(std::io::Error::other("injected WAL EIO (os error 5)"));
            }
            WalFault::SyncDataError => {
                f.write_all(buf)?;
                return Err(std::io::Error::other("injected WAL sync_data error"));
            }
            WalFault::ForeignAppend => {
                // This write succeeds; another writer then appends behind it before the
                // handle's next frame.
                f.write_all(buf)?;
                f.write_all(FOREIGN_WAL_BYTES)?;
                if wal_sync {
                    f.sync_data()?;
                }
                return Ok(());
            }
        }
    }
    f.write_all(buf)?;
    if wal_sync {
        f.sync_data()?;
    }
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[derive(Debug, Clone, Copy)]
enum WalFault {
    ShortWrite(usize),
    WriteEio,
    SyncDataError,
    /// The write succeeds, then `FOREIGN_WAL_BYTES` land behind it as if from another writer.
    ForeignAppend,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
const FOREIGN_WAL_BYTES: &[u8] = b"FOREIGN";

#[cfg(all(test, not(target_arch = "wasm32")))]
std::thread_local! {
    static NEXT_WAL_FAULT: std::cell::Cell<Option<WalFault>> = const { std::cell::Cell::new(None) };
    // WAL writes that still succeed before the armed fault fires.
    static WAL_FAULT_SKIP_WRITES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Arm `fault` for the next WAL write.
#[cfg(all(test, not(target_arch = "wasm32")))]
fn set_next_wal_fault(fault: Option<WalFault>) {
    set_wal_fault_after_writes(0, fault);
}

/// Arm `fault` for WAL write number `writes + 1`; the `writes` before it succeed. This lets a
/// test fail a later frame of a multi-frame batch after earlier frames reached the file.
#[cfg(all(test, not(target_arch = "wasm32")))]
fn set_wal_fault_after_writes(writes: usize, fault: Option<WalFault>) {
    WAL_FAULT_SKIP_WRITES.with(|c| c.set(writes));
    NEXT_WAL_FAULT.with(|c| c.set(fault));
}

#[cfg(all(test, not(target_arch = "wasm32")))]
fn take_next_wal_fault() -> Option<WalFault> {
    NEXT_WAL_FAULT.with(|armed| {
        let fault = armed.get()?;
        let skip = WAL_FAULT_SKIP_WRITES.with(std::cell::Cell::get);
        if skip > 0 {
            WAL_FAULT_SKIP_WRITES.with(|c| c.set(skip - 1));
            return None;
        }
        armed.set(None);
        Some(fault)
    })
}

#[cfg(test)]
mod sql_like_tests {
    use super::*;

    /// Direct restatement of the `LIKE` rules: `%` is any run, `_` is one character.
    fn reference_like(text: &[char], pattern: &[char]) -> bool {
        match pattern.split_first() {
            None => text.is_empty(),
            Some(('%', rest)) => (0..=text.len()).any(|i| reference_like(&text[i..], rest)),
            Some((p, rest)) => text
                .split_first()
                .is_some_and(|(t, tail)| (*p == '_' || p == t) && reference_like(tail, rest)),
        }
    }

    #[test]
    fn sql_like_matches_reference_for_every_short_text_and_pattern() {
        // Every string of up to four characters, so literal `%` and `_` in the text meet both
        // wildcards at every position, including empty inputs and `%%` runs.
        let mut words = vec![String::new()];
        let mut start = 0;
        for _ in 0..4 {
            let end = words.len();
            for i in start..end {
                for c in ['a', 'é', '%', '_'] {
                    words.push(format!("{}{c}", words[i]));
                }
            }
            start = end;
        }
        let chars: Vec<Vec<char>> = words.iter().map(|w| w.chars().collect()).collect();
        for (text, t) in words.iter().zip(&chars) {
            for (pattern, p) in words.iter().zip(&chars) {
                assert_eq!(
                    sql_like_match(text, pattern),
                    reference_like(t, p),
                    "text={text:?} pattern={pattern:?}"
                );
            }
        }
    }

    #[test]
    fn sql_like_many_wildcards_do_not_backtrack_exponentially() {
        let pattern = "a%".repeat(200);
        for text in ["a".repeat(2_000), "a%".repeat(1_000)] {
            assert!(sql_like_match(&text, &pattern));
            assert!(!sql_like_match(&text, &format!("{pattern}b")));
        }
    }

    #[test]
    fn query_sql_like_percent_wildcard_matches_text_containing_percent() {
        let mut db = TrajectEdgeDb::new();
        let outputs = [
            Some("50%"),
            Some("100%"),
            Some("100% done"),
            Some("Error%20rate"),
            Some("%s error"),
            Some("snake_case 5%"),
            Some("café 100% prêt"),
            Some("plain"),
            None,
        ];
        for (i, output) in outputs.into_iter().enumerate() {
            db.ingest_span(EdgeSpan {
                span_id: format!("sp-{i}"),
                trace_id: "tr-like".into(),
                name: "gen".into(),
                output_text: output.map(Into::into),
                timestamp_ms: 1_000 + i as u64,
                ..Default::default()
            })
            .unwrap();
        }

        for (pattern, expected) in [
            // A NULL `output_text` never matches.
            ("%", 8),
            ("%%", 8),
            ("100%", 2),
            // Edge `LIKE` ignores ASCII case.
            ("error%", 1),
            ("%error%", 2),
            ("%error", 1),
            ("50%x", 0),
            // `_` is a wildcard, so this matches every non-empty value.
            ("%_%", 8),
            ("snake_case%", 1),
            ("caf_ 100%", 1),
            ("%é%prêt", 1),
            ("plain", 1),
            ("", 0),
        ] {
            let sql = format!("SELECT COUNT(*) FROM spans WHERE output_text LIKE '{pattern}'");
            let result = db.query_sql(&sql).unwrap();
            assert_eq!(result.rows[0][0], JsonValue::Int(expected), "{sql}");
        }
    }
}
