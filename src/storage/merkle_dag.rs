//! Content-Addressed Merkle-DAG Prefix-Deduplicated Chunk Store.
//!
//! Solves the O(N^2) context prefix blowup of multi-turn AI agents:
//! - Every unique message or payload blob is BLAKE3-hashed and stored once (LZ4-compressed in packfiles).
//! - Each conversation turn stores a single 32-byte `dag_node` hash chained to its parent prefix node:
//!   `chunk_hash(m_i) = BLAKE3(0x00 || canonical_json(m_i))`
//!   `dag_node(i)     = BLAKE3(0x01 || parent_dag_node || chunk_hash(m_i))`
//! - Reconstructs full conversation histories in microseconds and provides native Prompt-Cache Hit
//!   & Invalidation Diagnostics (pinpointing exact cache-bust steps and invalidated token counts).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::codec::compress::{
    compress_with_codec, detect_media_format, frame_codec, CompressionCodec, CompressionProfile,
    MediaFormat, FRAME_HEADER_LEN, FRAME_MAGIC,
};
use crate::codec::json;
use crate::codec::lz4;
use crate::codec::media::{
    decode_blob_lossless, decode_frame_delta_lossless, decode_raw_image_lossless,
    encode_blob_lossless, encode_frame_delta_lossless, encode_raw_image_lossless, fastcdc_split,
    DecodedRawImage, PixelFormat, DELTA_HEADER_LEN, IMAGE_HEADER_LEN, IMAGE_MAGIC,
    MAX_IMAGE_PIXELS,
};
use crate::crypto::aead::KeyRing;
use crate::crypto::blake3::Blake3Hasher;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::{Hash256, SpanId};
use crate::model::pricing::approx_tokens;
use crate::model::span::ChatMessage;
use crate::storage::disk_index::DiskHashIndex;
use crate::storage::object_store::ObjectStore;

pub const DEFAULT_MAX_RAM_INDEX_ENTRIES: usize = 262_144;
const DEFAULT_DISK_INDEX_CACHE_BYTES: usize = 8 * 1024 * 1024;
const CHUNK_LOC_VSIZE: usize = 20;
const DAG_NODE_VSIZE: usize = 77;

/// Maximum target size for one batched remote `.tpak` Merkle packfile (`64 MiB`).
pub const MAX_REMOTE_TPAK_BYTES: usize = 64 * 1024 * 1024;
const REMOTE_TPAK_MAGIC: &[u8; 4] = b"TPAK";
const REMOTE_TPAK_VERSION: u32 = 1;
const REMOTE_TIDX_MAGIC: &[u8; 4] = b"MTIX";
const REMOTE_TIDX_VERSION: u32 = 1;
const CHECKPOINT_META_MAGIC: &[u8; 4] = b"MCKP";
const CHECKPOINT_META_VERSION: u32 = 1;
const CHECKPOINT_META_LEN: usize = 48;

pub(crate) const FASTCDC_MANIFEST_MAGIC: &[u8; 4] = b"FM01";
pub(crate) const IMAGE_DELTA_ENVELOPE_MAGIC: &[u8; 4] = b"FD01";
const IMAGE_DELTA_ENVELOPE_HEADER_LEN: usize = 46;
const MAX_IMAGE_DELTA_DEPTH: usize = 32;
const FASTCDC_MIN_CHUNK: usize = 4096;
const FASTCDC_AVG_CHUNK: usize = 16384;
const FASTCDC_MAX_CHUNK: usize = 65536;

/// Metadata returned when storing a FastCDC-chunked multimodal blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlobInfo {
    pub blob_hash: Hash256,
    pub raw_bytes: u64,
    pub stored_bytes: u64,
    pub chunk_count: usize,
    pub deduped_chunks: usize,
    pub media_format: &'static str,
}

/// Metadata returned when storing a bit-exact lossless raw image or temporal frame delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredImageInfo {
    pub media_hash: Hash256,
    pub raw_bytes: u64,
    pub stored_bytes: u64,
    pub codec: &'static str,
    pub is_delta: bool,
}

/// Stable string label for a detected `MediaFormat`.
pub fn media_format_str(fmt: MediaFormat) -> &'static str {
    match fmt {
        MediaFormat::Unknown => "unknown",
        MediaFormat::Jpeg => "jpeg",
        MediaFormat::Png => "png",
        MediaFormat::Webp => "webp",
        MediaFormat::Gif => "gif",
        MediaFormat::IsoBmff => "iso_bmff",
        MediaFormat::Pdf => "pdf",
        MediaFormat::Flac => "flac",
        MediaFormat::OggOpus => "ogg_opus",
        MediaFormat::Mp3 => "mp3",
        MediaFormat::Gzip => "gzip",
        MediaFormat::Zstd => "zstd",
        MediaFormat::ZipOrParquet => "zip_or_parquet",
    }
}

/// Transparently decode either a `TC01` adaptive lossless frame or a legacy LZ4 chunk frame.
pub(crate) fn decode_chunk_payload(payload: &[u8], expected_raw_len: usize) -> Result<Vec<u8>> {
    let raw = if payload.len() >= FRAME_HEADER_LEN && &payload[..4] == FRAME_MAGIC {
        decode_blob_lossless(payload, expected_raw_len)?
    } else {
        lz4::decompress_bounded(payload, expected_raw_len)?
    };
    if raw.len() != expected_raw_len {
        return Err(DbError::Corruption(format!(
            "chunk decoded length {} != expected {expected_raw_len}",
            raw.len()
        )));
    }
    Ok(raw)
}

fn image_codec_label(encoded: &[u8], is_delta: bool) -> &'static str {
    if is_delta {
        let inner_off = IMAGE_DELTA_ENVELOPE_HEADER_LEN + DELTA_HEADER_LEN;
        let inner = encoded.get(inner_off..).and_then(frame_codec);
        match inner {
            Some(CompressionCodec::Raw) => "fd01_td01_raw",
            Some(CompressionCodec::Rle) => "fd01_td01_rle",
            Some(CompressionCodec::Lz4Fast) => "fd01_td01_lz4_fast",
            Some(CompressionCodec::Lz4Hc) => "fd01_td01_lz4_hc",
            Some(CompressionCodec::Rans) => "fd01_td01_rans",
            Some(CompressionCodec::LzRans) => "fd01_td01_lz_rans",
            Some(CompressionCodec::DeltaRans) => "fd01_td01_delta_rans",
            Some(CompressionCodec::BwtMtfRleRans) => "fd01_td01_bwt_mtf_rle_rans",
            None => "fd01_td01",
        }
    } else {
        let inner = encoded.get(IMAGE_HEADER_LEN..).and_then(frame_codec);
        match inner {
            Some(CompressionCodec::Raw) => "ti01_raw",
            Some(CompressionCodec::Rle) => "ti01_rle",
            Some(CompressionCodec::Lz4Fast) => "ti01_lz4_fast",
            Some(CompressionCodec::Lz4Hc) => "ti01_lz4_hc",
            Some(CompressionCodec::Rans) => "ti01_rans",
            Some(CompressionCodec::LzRans) => "ti01_lz_rans",
            Some(CompressionCodec::DeltaRans) => "ti01_delta_rans",
            Some(CompressionCodec::BwtMtfRleRans) => "ti01_bwt_mtf_rle_rans",
            None => "ti01",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ChunkLocation {
    pack_id: u32,
    offset: u64,
    compressed_len: u32,
    raw_len: u32,
}

impl ChunkLocation {
    #[inline]
    fn encode_fixed(&self) -> [u8; CHUNK_LOC_VSIZE] {
        let mut buf = [0u8; CHUNK_LOC_VSIZE];
        buf[0..4].copy_from_slice(&self.pack_id.to_le_bytes());
        buf[4..12].copy_from_slice(&self.offset.to_le_bytes());
        buf[12..16].copy_from_slice(&self.compressed_len.to_le_bytes());
        buf[16..20].copy_from_slice(&self.raw_len.to_le_bytes());
        buf
    }

    #[inline]
    fn decode_fixed(buf: &[u8; CHUNK_LOC_VSIZE]) -> Self {
        Self {
            pack_id: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            offset: u64::from_le_bytes(buf[4..12].try_into().unwrap()),
            compressed_len: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            raw_len: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DagNode {
    pub node_hash: Hash256,
    pub parent_hash: Option<Hash256>,
    pub chunk_hash: Hash256,
    pub depth: u32,
    pub approx_tokens: u32,
}

impl DagNode {
    #[inline]
    fn encode_fixed(&self) -> [u8; DAG_NODE_VSIZE] {
        let mut buf = [0u8; DAG_NODE_VSIZE];
        match self.parent_hash {
            Some(p) => {
                buf[0] = 1;
                buf[1..33].copy_from_slice(&p.0);
            }
            None => {
                buf[0] = 0;
            }
        }
        buf[33..65].copy_from_slice(&self.chunk_hash.0);
        buf[65..69].copy_from_slice(&self.depth.to_le_bytes());
        buf[69..73].copy_from_slice(&self.approx_tokens.to_le_bytes());
        let crc = crc32c(&buf[0..73]);
        buf[73..77].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    #[inline]
    fn decode_fixed(node_hash: Hash256, buf: &[u8; DAG_NODE_VSIZE]) -> Result<Self> {
        let stored_crc = u32::from_le_bytes(buf[73..77].try_into().unwrap());
        if crc32c(&buf[0..73]) != stored_crc {
            return Err(DbError::Corruption(format!(
                "disk index DAG node {} CRC32C mismatch",
                node_hash.to_hex()
            )));
        }
        let parent_hash = match buf[0] {
            0 => None,
            1 => {
                let mut ph = [0u8; 32];
                ph.copy_from_slice(&buf[1..33]);
                Some(Hash256(ph))
            }
            v => {
                return Err(DbError::Corruption(format!(
                    "disk index DAG node {} invalid has_parent flag {v}",
                    node_hash.to_hex()
                )));
            }
        };
        let mut ch = [0u8; 32];
        ch.copy_from_slice(&buf[33..65]);
        let depth = u32::from_le_bytes(buf[65..69].try_into().unwrap());
        let approx_tokens = u32::from_le_bytes(buf[69..73].try_into().unwrap());
        Ok(Self {
            node_hash,
            parent_hash,
            chunk_hash: Hash256(ch),
            depth,
            approx_tokens,
        })
    }
}

#[derive(Debug, Default, Clone)]
pub struct MerkleDagStats {
    pub unique_chunks: usize,
    pub unique_dag_nodes: usize,
    pub total_logical_bytes: u64,
    pub total_physical_bytes: u64,
    pub total_message_refs: u64,
    pub deduplicated_message_refs: u64,
    pub ram_index_entries: usize,
    pub disk_index_entries: u64,
    /// Bytes of packfile + `dag_nodes.log` replayed on `open()` (0 when booted from a fresh `checkpoint.meta`!).
    pub replayed_log_bytes: u64,
}

impl MerkleDagStats {
    pub fn dedup_savings_ratio(&self) -> f64 {
        if self.total_physical_bytes == 0 {
            1.0
        } else {
            (self.total_logical_bytes as f64) / (self.total_physical_bytes as f64)
        }
    }
}

#[derive(Debug, Clone)]
pub struct CacheStepDiagnosis {
    pub span_id: SpanId,
    pub step_index: u32,
    pub total_messages: u32,
    pub total_tokens: u64,
    pub shared_prefix_messages: u32,
    pub shared_prefix_tokens: u64,
    pub cache_hit_rate: f64,
    pub cache_busted: bool,
    pub bust_reason: Option<String>,
    pub invalidated_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct PromptCacheReport {
    pub turns_analyzed: usize,
    pub total_prompt_tokens: u64,
    pub total_reusable_prefix_tokens: u64,
    pub overall_prefix_reuse_rate: f64,
    pub cache_bust_count: usize,
    pub steps: Vec<CacheStepDiagnosis>,
}

struct MerkleReadIndex {
    chunks: HashMap<Hash256, ChunkLocation>,
    nodes: HashMap<Hash256, DagNode>,
    /// True byte- and entry-bounded LRU cache (`hash -> (payload, last_access_tick)`).
    blob_cache: HashMap<Hash256, (Vec<u8>, u64)>,
    lru_tick: u64,
    cache_bytes: usize,
    max_cache_entries: usize,
    max_cache_bytes: usize,
}

impl MerkleReadIndex {
    fn cache_insert(&mut self, hash: Hash256, data: Vec<u8>) {
        let len = data.len();
        if len > 256 * 1024 || len > self.max_cache_bytes {
            return;
        }
        self.lru_tick = self.lru_tick.wrapping_add(1);
        let tick = self.lru_tick;
        if let Some((old, _)) = self.blob_cache.insert(hash, (data, tick)) {
            self.cache_bytes = self.cache_bytes.saturating_sub(old.len());
        }
        self.cache_bytes = self.cache_bytes.saturating_add(len);
        // Evict strictly the oldest (least-recently-used) entries until within both caps!
        while self.blob_cache.len() > self.max_cache_entries
            || self.cache_bytes > self.max_cache_bytes
        {
            let Some((&victim, _)) = self.blob_cache.iter().min_by_key(|(_, (_, t))| *t) else {
                break;
            };
            if let Some((evicted, _)) = self.blob_cache.remove(&victim) {
                self.cache_bytes = self.cache_bytes.saturating_sub(evicted.len());
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RemoteChunkLoc {
    pack_id: u32,
    offset: u64,
    raw_len: u32,
    comp_len: u32,
}

#[derive(Debug, Clone, Copy)]
struct RemoteDagLoc {
    pack_id: u32,
    offset: u64,
}

#[derive(Default)]
struct RemotePackDirectory {
    loaded_pack_ids: HashSet<u32>,
    chunks: HashMap<Hash256, RemoteChunkLoc>,
    nodes: HashMap<Hash256, RemoteDagLoc>,
}

/// Lock-free (with respect to `DbInner`) cloneable handle for hydrating spans from local packfiles,
/// bounded disk-backed Merkle indexes, or remote S3 ObjectStore WITHOUT holding the global database lock!
#[derive(Clone)]
pub struct MerkleReadHandle {
    dir: PathBuf,
    index: Arc<RwLock<MerkleReadIndex>>,
    chunk_disk_idx: Arc<DiskHashIndex<CHUNK_LOC_VSIZE>>,
    node_disk_idx: Arc<DiskHashIndex<DAG_NODE_VSIZE>>,
    key_ring: Option<KeyRing>,
    remote_store: Option<(Arc<dyn ObjectStore>, String)>,
    remote_packs: Arc<RwLock<RemotePackDirectory>>,
}

impl MerkleReadHandle {
    fn lookup_chunk_location(&self, hash: Hash256) -> Result<Option<ChunkLocation>> {
        let hot = self
            .index
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .chunks
            .get(&hash)
            .copied();
        if hot.is_some() {
            return Ok(hot);
        }
        if let Some(raw) = self.chunk_disk_idx.get(&hash.0)? {
            return Ok(Some(ChunkLocation::decode_fixed(&raw)));
        }
        Ok(None)
    }

    pub fn get_dag_node(&self, hash: Hash256) -> Result<Option<DagNode>> {
        let hot = self
            .index
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .nodes
            .get(&hash)
            .copied();
        if hot.is_some() {
            return Ok(hot);
        }
        if let Some(raw) = self.node_disk_idx.get(&hash.0)? {
            return Ok(Some(DagNode::decode_fixed(hash, &raw)?));
        }
        Ok(None)
    }

    pub fn read_blob(&self, hash: Hash256) -> Result<Vec<u8>> {
        let local_loc = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some((cached, _)) = idx.blob_cache.get(&hash) {
                let hit = cached.clone();
                drop(idx);
                if let Ok(mut w) = self.index.write() {
                    w.lru_tick = w.lru_tick.wrapping_add(1);
                    let tick = w.lru_tick;
                    if let Some((_, t)) = w.blob_cache.get_mut(&hash) {
                        *t = tick;
                    }
                }
                return Ok(hit);
            }
            idx.chunks.get(&hash).copied()
        };
        let local_loc = match local_loc {
            Some(loc) => Some(loc),
            None => self
                .chunk_disk_idx
                .get(&hash.0)?
                .map(|raw| ChunkLocation::decode_fixed(&raw)),
        };

        let (raw_len, stored_crc, comp_owned): (u32, u32, Vec<u8>) = if let Some(loc) = local_loc {
            let mut f = File::open(pack_path(&self.dir, loc.pack_id))?;
            f.seek(SeekFrom::Start(loc.offset + 40))?;
            let mut crc_and_comp = vec![0u8; 4 + loc.compressed_len as usize];
            f.read_exact(&mut crc_and_comp)?;
            let scrc = u32::from_le_bytes(crc_and_comp[0..4].try_into().unwrap());
            (loc.raw_len, scrc, crc_and_comp[4..].to_vec())
        } else if let Some((ref store, ref prefix)) = self.remote_store {
            let mut packed_loc = self
                .remote_packs
                .read()
                .ok()
                .and_then(|g| g.chunks.get(&hash).copied());
            if packed_loc.is_none() {
                let _ = refresh_remote_pack_dir(&self.remote_packs, store.as_ref(), prefix);
                packed_loc = self
                    .remote_packs
                    .read()
                    .ok()
                    .and_then(|g| g.chunks.get(&hash).copied());
            }
            let buf = if let Some(rloc) = packed_loc {
                let tpak_key = remote_pack_key(prefix, rloc.pack_id);
                let rec_len = 44u64
                    .checked_add(rloc.comp_len as u64)
                    .ok_or_else(|| DbError::Corruption("remote tpak chunk length overflow".into()))?;
                let end_inclusive = rloc
                    .offset
                    .checked_add(rec_len.saturating_sub(1))
                    .ok_or_else(|| DbError::Corruption("remote tpak chunk offset overflow".into()))?;
                store.get_range(&tpak_key, rloc.offset, end_inclusive)?
            } else {
                // 100% backwards-compatible fallback to legacy per-chunk `{prefix}/chunks/{hash}.blk`
                let key = format!("{prefix}/chunks/{}.blk", hash.to_hex());
                store.get(&key)?
            };
            if buf.len() < 44 || &buf[0..32] != hash.0.as_slice() {
                return Err(DbError::Corruption(format!(
                    "remote Merkle chunk {} header/hash mismatch",
                    hash.to_hex()
                )));
            }
            let rlen = u32::from_le_bytes(buf[32..36].try_into().unwrap());
            let clen = u32::from_le_bytes(buf[36..40].try_into().unwrap()) as usize;
            let scrc = u32::from_le_bytes(buf[40..44].try_into().unwrap());
            if 44 + clen != buf.len() {
                return Err(DbError::Corruption(format!(
                    "remote Merkle chunk {} truncated",
                    hash.to_hex()
                )));
            }
            (rlen, scrc, buf[44..].to_vec())
        } else {
            return Err(DbError::NotFound(format!("chunk {}", hash.to_hex())));
        };

        let comp = &comp_owned;
        if crc32c(comp) != stored_crc {
            return Err(DbError::Corruption(format!(
                "chunk {} CRC32C mismatch on read",
                hash.to_hex()
            )));
        }
        let decrypted: Vec<u8>;
        let lz4_bytes: &[u8] = if let Some(kr) = self.key_ring.as_ref() {
            if !crate::crypto::aead::is_aead_envelope(comp) {
                return Err(DbError::Corruption(format!(
                    "plaintext Merkle chunk {} rejected while KMS KeyRing is configured (downgrade protection)",
                    hash.to_hex()
                )));
            }
            decrypted = kr.decrypt(&hash.0, comp)?;
            &decrypted
        } else if crate::crypto::aead::is_aead_envelope(comp) {
            return Err(DbError::Corruption(
                "Merkle chunk is AEAD-encrypted but no KMS KeyRing was configured".into(),
            ));
        } else {
            comp
        };
        let raw = decode_chunk_payload(lz4_bytes, raw_len as usize).map_err(|e| match e {
            DbError::Corruption(msg) => {
                DbError::Corruption(format!("chunk {}: {msg}", hash.to_hex()))
            }
            other => other,
        })?;
        // Populate byte-bounded LRU blob_cache so repeated hydrations of shared prompt prefixes hit RAM!
        if raw.len() <= 256 * 1024
            && let Ok(mut idx) = self.index.write()
        {
            idx.cache_insert(hash, raw.clone());
        }
        Ok(raw)
    }

    pub fn read_blob_optional(&self, hash: Hash256) -> Result<Option<Vec<u8>>> {
        match self.read_blob(hash) {
            Ok(v) => Ok(Some(v)),
            Err(DbError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Reconstruct a FastCDC multi-chunk multimodal blob from its `FM01` manifest,
    /// enforcing `raw_len <= max_bytes` BEFORE allocation and verifying exact BLAKE3(`0x02 || data`).
    pub fn get_blob_fastcdc(
        &self,
        blob_hash: &Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        let Some(manifest) = self.read_blob_optional(*blob_hash)? else {
            return Ok(None);
        };
        if manifest.len() < 16 || &manifest[0..4] != FASTCDC_MANIFEST_MAGIC {
            return Err(DbError::Corruption(format!(
                "blob {} invalid FM01 manifest header",
                blob_hash.to_hex()
            )));
        }
        let raw_len = u64::from_le_bytes(manifest[4..12].try_into().unwrap());
        let chunk_count = u32::from_le_bytes(manifest[12..16].try_into().unwrap()) as usize;
        let expected_manifest_len = chunk_count
            .checked_mul(32)
            .and_then(|v| v.checked_add(16))
            .ok_or_else(|| DbError::Corruption("FM01 manifest length overflow".into()))?;
        if manifest.len() != expected_manifest_len {
            return Err(DbError::Corruption(format!(
                "blob {} FM01 manifest length {} != expected {expected_manifest_len}",
                blob_hash.to_hex(),
                manifest.len()
            )));
        }
        if raw_len > max_bytes as u64 {
            return Err(DbError::PayloadTooLarge(format!(
                "blob {} size {raw_len} exceeds limit {max_bytes}",
                blob_hash.to_hex()
            )));
        }
        let raw_len_usize = usize::try_from(raw_len)
            .map_err(|_| DbError::PayloadTooLarge("blob size exceeds addressable memory".into()))?;
        let mut out = Vec::with_capacity(raw_len_usize);
        for i in 0..chunk_count {
            let base = 16 + i * 32;
            let mut ch = [0u8; 32];
            ch.copy_from_slice(&manifest[base..base + 32]);
            let chunk = self.read_blob(Hash256(ch))?;
            let new_len = out.len().checked_add(chunk.len()).ok_or_else(|| {
                DbError::Corruption("FM01 reassembled blob length overflow".into())
            })?;
            if new_len > raw_len_usize {
                return Err(DbError::Corruption(format!(
                    "blob {} reassembled chunks exceed declared raw_len {raw_len_usize}",
                    blob_hash.to_hex()
                )));
            }
            out.extend_from_slice(&chunk);
        }
        if out.len() != raw_len_usize {
            return Err(DbError::Corruption(format!(
                "blob {} reassembled length {} != declared {raw_len_usize}",
                blob_hash.to_hex(),
                out.len()
            )));
        }
        let mut hasher = Blake3Hasher::new();
        hasher.update(&[0x02]);
        hasher.update(&out);
        if hasher.finalize() != blob_hash.0 {
            return Err(DbError::Corruption(format!(
                "blob {} BLAKE3(0x02 || data) mismatch after FastCDC reassembly",
                blob_hash.to_hex()
            )));
        }
        Ok(Some(out))
    }

    /// Reconstruct a bit-exact lossless raw image (`TI01` keyframe or `FD01`/`TD01` temporal delta chain),
    /// iteratively resolving up to 32 delta hops with zero recursion and strict pixel bounds.
    pub fn get_raw_image_lossless(
        &self,
        media_hash: &Hash256,
        max_pixels: usize,
    ) -> Result<Option<DecodedRawImage>> {
        let cap_pixels = max_pixels.min(MAX_IMAGE_PIXELS);
        let mut curr = *media_hash;
        let mut delta_stack: Vec<(u32, u32, PixelFormat, Vec<u8>)> = Vec::new();
        let mut visited: HashSet<Hash256> = HashSet::new();

        loop {
            if !visited.insert(curr) {
                return Err(DbError::Corruption(format!(
                    "cycle detected in FD01 image delta chain at {}",
                    curr.to_hex()
                )));
            }
            let raw = match self.read_blob_optional(curr)? {
                Some(b) => b,
                None if delta_stack.is_empty() => return Ok(None),
                None => {
                    return Err(DbError::Corruption(format!(
                        "missing reference frame {} in FD01 delta chain",
                        curr.to_hex()
                    )));
                }
            };

            if raw.len() >= IMAGE_HEADER_LEN && &raw[..4] == IMAGE_MAGIC {
                let mut img = decode_raw_image_lossless(&raw, cap_pixels)?;
                while let Some((w, h, fmt, td01)) = delta_stack.pop() {
                    if img.width != w || img.height != h || img.format != fmt {
                        return Err(DbError::Corruption(
                            "FD01 delta chain dimension/format mismatch".into(),
                        ));
                    }
                    img.pixels = decode_frame_delta_lossless(&img.pixels, &td01)?;
                }
                // End-to-end cryptographic verification against requested `media_hash`
                let mut hasher = Blake3Hasher::new();
                hasher.update(&[0x03]);
                hasher.update(&img.width.to_le_bytes());
                hasher.update(&img.height.to_le_bytes());
                hasher.update(&[img.format as u8]);
                hasher.update(&img.pixels);
                if hasher.finalize() != media_hash.0 {
                    return Err(DbError::Corruption(format!(
                        "image {} BLAKE3(0x03) mismatch after reconstruction",
                        media_hash.to_hex()
                    )));
                }
                return Ok(Some(img));
            } else if raw.len() >= IMAGE_DELTA_ENVELOPE_HEADER_LEN
                && &raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC
            {
                if delta_stack.len() >= MAX_IMAGE_DELTA_DEPTH {
                    return Err(DbError::Corruption(format!(
                        "FD01 image delta chain exceeds max depth {MAX_IMAGE_DELTA_DEPTH}"
                    )));
                }
                let mut prev = [0u8; 32];
                prev.copy_from_slice(&raw[4..36]);
                let chain_depth = raw[36] as usize;
                if chain_depth == 0 || chain_depth > MAX_IMAGE_DELTA_DEPTH {
                    return Err(DbError::Corruption(format!(
                        "invalid FD01 chain_depth {chain_depth}"
                    )));
                }
                let width = u32::from_le_bytes(raw[37..41].try_into().unwrap());
                let height = u32::from_le_bytes(raw[41..45].try_into().unwrap());
                let fmt = PixelFormat::from_u8(raw[45]).ok_or_else(|| {
                    DbError::Codec(format!("unknown FD01 pixel format {}", raw[45]))
                })?;
                let num_pixels = (width as usize)
                    .checked_mul(height as usize)
                    .ok_or_else(|| DbError::Codec("FD01 image dimensions overflow".into()))?;
                if num_pixels > cap_pixels {
                    return Err(DbError::PayloadTooLarge(format!(
                        "FD01 pixel count {num_pixels} exceeds limit {cap_pixels}"
                    )));
                }
                delta_stack.push((
                    width,
                    height,
                    fmt,
                    raw[IMAGE_DELTA_ENVELOPE_HEADER_LEN..].to_vec(),
                ));
                curr = Hash256(prev);
            } else {
                return Err(DbError::Codec(format!(
                    "chunk {} is not a valid TI01 or FD01 lossless image",
                    curr.to_hex()
                )));
            }
        }
    }

    pub fn node_chain(&self, head: Hash256) -> Result<Vec<DagNode>> {
        let mut chain = Vec::new();
        let mut curr = Some(head);
        let mut guard = 0usize;
        while let Some(h) = curr {
            guard += 1;
            if guard > 100_000 {
                return Err(DbError::Corruption("cycle detected in Merkle-DAG".into()));
            }
            let local_node = self.get_dag_node(h)?;
            let node = if let Some(n) = local_node {
                n
            } else if let Some((ref store, ref prefix)) = self.remote_store {
                let mut packed_loc = self
                    .remote_packs
                    .read()
                    .ok()
                    .and_then(|g| g.nodes.get(&h).copied());
                if packed_loc.is_none() {
                    let _ = refresh_remote_pack_dir(&self.remote_packs, store.as_ref(), prefix);
                    packed_loc = self
                        .remote_packs
                        .read()
                        .ok()
                        .and_then(|g| g.nodes.get(&h).copied());
                }
                let rec = if let Some(rloc) = packed_loc {
                    let tpak_key = remote_pack_key(prefix, rloc.pack_id);
                    let end_inclusive = rloc
                        .offset
                        .checked_add(108)
                        .ok_or_else(|| DbError::Corruption("remote tpak dag offset overflow".into()))?;
                    store.get_range(&tpak_key, rloc.offset, end_inclusive)?
                } else {
                    // 100% backwards-compatible fallback to legacy per-node `{prefix}/dag/{hash}.dag`
                    let key = format!("{prefix}/dag/{}.dag", h.to_hex());
                    store.get(&key)?
                };
                if rec.len() != 109 {
                    return Err(DbError::Corruption(format!(
                        "remote DAG node {} invalid size {}",
                        h.to_hex(),
                        rec.len()
                    )));
                }
                let expected_crc = u32::from_le_bytes(rec[105..109].try_into().unwrap());
                if crc32c(&rec[0..105]) != expected_crc {
                    return Err(DbError::Corruption(format!(
                        "remote DAG node {} CRC32C mismatch",
                        h.to_hex()
                    )));
                }
                let mut nh = [0u8; 32];
                nh.copy_from_slice(&rec[0..32]);
                let parent_hash = if rec[32] == 1 {
                    let mut ph = [0u8; 32];
                    ph.copy_from_slice(&rec[33..65]);
                    Some(Hash256(ph))
                } else {
                    None
                };
                let mut ch = [0u8; 32];
                ch.copy_from_slice(&rec[65..97]);
                let depth = u32::from_le_bytes(rec[97..101].try_into().unwrap());
                let approx_tokens = u32::from_le_bytes(rec[101..105].try_into().unwrap());
                DagNode {
                    node_hash: Hash256(nh),
                    parent_hash,
                    chunk_hash: Hash256(ch),
                    depth,
                    approx_tokens,
                }
            } else {
                return Err(DbError::NotFound(format!("DAG node {}", h.to_hex())));
            };
            chain.push(node);
            curr = node.parent_hash;
        }
        chain.reverse();
        Ok(chain)
    }

    pub fn reconstruct_messages(&self, head: Hash256) -> Result<Vec<ChatMessage>> {
        let chain = self.node_chain(head)?;
        let mut msgs = Vec::with_capacity(chain.len());
        for node in chain {
            let bytes = self.read_blob(node.chunk_hash)?;
            let s = std::str::from_utf8(&bytes)
                .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in message chunk: {e}")))?;
            let val = json::parse(s)?;
            if let Some(m) = ChatMessage::from_json(&val) {
                msgs.push(m);
            }
        }
        Ok(msgs)
    }
}

/// Off-lock batched remote Merkle upload payload (holds raw chunks + DAG records to be packed
/// into 64 MiB `.tpak` + `.tidx` packfiles and uploaded to `ObjectStore` with ZERO DB lock held!).
pub struct PendingRemoteMerkleBatch {
    store: Arc<dyn ObjectStore>,
    prefix: String,
    first_pack_id: u32,
    chunks: Vec<(Hash256, Vec<u8>)>,
    dags: Vec<(Hash256, [u8; 109])>,
    pub_pack_id: u32,
    pub_pack_offset: u64,
    pub_dag_offset: u64,
}

type DecodedRemotePack = (u32, Vec<(Hash256, RemoteChunkLoc)>, Vec<(Hash256, RemoteDagLoc)>);

/// Receipt returned after off-lock `.tpak` + `.tidx` upload completes; recorded into `MerkleDagStore`
/// under a brief lock in Phase 3.
pub struct UploadedRemoteMerkleBatch {
    pub packs_uploaded: usize,
    pub puts_issued: usize,
    next_pack_id: u32,
    pub_pack_id: u32,
    pub_pack_offset: u64,
    pub_dag_offset: u64,
    loaded_packs: Vec<DecodedRemotePack>,
}

impl PendingRemoteMerkleBatch {
    /// Pack pending chunks & DAG nodes into 64 MiB `.tpak` + compact `.tidx` packfiles and upload
    /// to `ObjectStore` completely OFF any database lock (cuts S3 PUT count by ~1,000×–4,000×!).
    pub fn upload(
        mut self,
    ) -> std::result::Result<UploadedRemoteMerkleBatch, Box<(DbError, PendingRemoteMerkleBatch)>> {
        if self.chunks.is_empty() && self.dags.is_empty() {
            return Ok(UploadedRemoteMerkleBatch {
                packs_uploaded: 0,
                puts_issued: 0,
                next_pack_id: self.first_pack_id,
                pub_pack_id: self.pub_pack_id,
                pub_pack_offset: self.pub_pack_offset,
                pub_dag_offset: self.pub_dag_offset,
                loaded_packs: Vec::new(),
            });
        }

        // Deduplicate chunks and DAG nodes within this batch while preserving order
        let mut seen_chunks: HashSet<Hash256> = HashSet::with_capacity(self.chunks.len());
        let unique_chunks: Vec<(Hash256, Vec<u8>)> = self
            .chunks
            .drain(..)
            .filter(|(h, _)| seen_chunks.insert(*h))
            .collect();
        let mut seen_dags: HashSet<Hash256> = HashSet::with_capacity(self.dags.len());
        let unique_dags: Vec<(Hash256, [u8; 109])> = self
            .dags
            .drain(..)
            .filter(|(h, _)| seen_dags.insert(*h))
            .collect();

        // Partition into 64 MiB-bounded packs: (pack_id, chunk_entries, dag_entries, tpak_bytes)
        struct BuiltPack {
            pack_id: u32,
            tpak_bytes: Vec<u8>,
            tidx_bytes: Vec<u8>,
            chunk_locs: Vec<(Hash256, RemoteChunkLoc)>,
            dag_locs: Vec<(Hash256, RemoteDagLoc)>,
            raw_chunks: Vec<(Hash256, Vec<u8>)>,
            raw_dags: Vec<(Hash256, [u8; 109])>,
        }

        let finalize_pack = |pack_id: u32,
                             mut tpak: Vec<u8>,
                             mut chunk_locs: Vec<(Hash256, RemoteChunkLoc)>,
                             mut dag_locs: Vec<(Hash256, RemoteDagLoc)>,
                             raw_chunks: Vec<(Hash256, Vec<u8>)>,
                             raw_dags: Vec<(Hash256, [u8; 109])>|
         -> BuiltPack {
            let tpak_crc = crc32c(&tpak);
            tpak.extend_from_slice(&tpak_crc.to_le_bytes());

            chunk_locs.sort_by_key(|(h, _)| h.0);
            dag_locs.sort_by_key(|(h, _)| h.0);
            let tidx_bytes = encode_remote_pack_tidx(pack_id, &chunk_locs, &dag_locs);
            BuiltPack {
                pack_id,
                tpak_bytes: tpak,
                tidx_bytes,
                chunk_locs,
                dag_locs,
                raw_chunks,
                raw_dags,
            }
        };

        let start_pack_buf = |pack_id: u32| -> Vec<u8> {
            let mut buf = Vec::with_capacity(64 * 1024);
            buf.extend_from_slice(REMOTE_TPAK_MAGIC);
            buf.extend_from_slice(&REMOTE_TPAK_VERSION.to_le_bytes());
            buf.extend_from_slice(&pack_id.to_le_bytes());
            buf
        };

        let mut packs: Vec<BuiltPack> = Vec::new();
        let mut cur_pack_id = self.first_pack_id.max(1);
        let mut cur_tpak = start_pack_buf(cur_pack_id);
        let mut cur_chunk_locs: Vec<(Hash256, RemoteChunkLoc)> = Vec::new();
        let mut cur_dag_locs: Vec<(Hash256, RemoteDagLoc)> = Vec::new();
        let mut cur_raw_chunks: Vec<(Hash256, Vec<u8>)> = Vec::new();
        let mut cur_raw_dags: Vec<(Hash256, [u8; 109])> = Vec::new();

        for (h, buf) in unique_chunks {
            if buf.len() < 44 {
                continue;
            }
            if cur_tpak.len() > 12 && cur_tpak.len() + buf.len() + 4 > MAX_REMOTE_TPAK_BYTES {
                packs.push(finalize_pack(
                    cur_pack_id,
                    cur_tpak,
                    cur_chunk_locs,
                    cur_dag_locs,
                    cur_raw_chunks,
                    cur_raw_dags,
                ));
                cur_pack_id = cur_pack_id.saturating_add(1);
                cur_tpak = start_pack_buf(cur_pack_id);
                cur_chunk_locs = Vec::new();
                cur_dag_locs = Vec::new();
                cur_raw_chunks = Vec::new();
                cur_raw_dags = Vec::new();
            }
            let offset = cur_tpak.len() as u64;
            let raw_len = u32::from_le_bytes(buf[32..36].try_into().unwrap());
            let comp_len = u32::from_le_bytes(buf[36..40].try_into().unwrap());
            cur_tpak.extend_from_slice(&buf);
            cur_chunk_locs.push((
                h,
                RemoteChunkLoc {
                    pack_id: cur_pack_id,
                    offset,
                    raw_len,
                    comp_len,
                },
            ));
            cur_raw_chunks.push((h, buf));
        }

        for (h, rec) in unique_dags {
            if cur_tpak.len() > 12 && cur_tpak.len() + 109 + 4 > MAX_REMOTE_TPAK_BYTES {
                packs.push(finalize_pack(
                    cur_pack_id,
                    cur_tpak,
                    cur_chunk_locs,
                    cur_dag_locs,
                    cur_raw_chunks,
                    cur_raw_dags,
                ));
                cur_pack_id = cur_pack_id.saturating_add(1);
                cur_tpak = start_pack_buf(cur_pack_id);
                cur_chunk_locs = Vec::new();
                cur_dag_locs = Vec::new();
                cur_raw_chunks = Vec::new();
                cur_raw_dags = Vec::new();
            }
            let offset = cur_tpak.len() as u64;
            cur_tpak.extend_from_slice(&rec);
            cur_dag_locs.push((
                h,
                RemoteDagLoc {
                    pack_id: cur_pack_id,
                    offset,
                },
            ));
            cur_raw_dags.push((h, rec));
        }

        if !cur_chunk_locs.is_empty() || !cur_dag_locs.is_empty() {
            packs.push(finalize_pack(
                cur_pack_id,
                cur_tpak,
                cur_chunk_locs,
                cur_dag_locs,
                cur_raw_chunks,
                cur_raw_dags,
            ));
            cur_pack_id = cur_pack_id.saturating_add(1);
        }

        let mut loaded_packs = Vec::with_capacity(packs.len());
        let mut puts_issued = 0usize;
        let mut iter = packs.into_iter();
        while let Some(pack) = iter.next() {
            let tpak_key = remote_pack_key(&self.prefix, pack.pack_id);
            let tidx_key = remote_pack_tidx_key(&self.prefix, pack.pack_id);

            let put_with_retry = |key: &str, data: &[u8]| -> Result<()> {
                let mut last_err = None;
                for _ in 0..3 {
                    match self.store.put(key, data) {
                        Ok(()) => return Ok(()),
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap())
            };

            // Upload `.tpak` payload FIRST, then `.tidx` pack directory so stateless readers
            // NEVER observe an index pointing to an absent `.tpak`!
            if let Err(e) = put_with_retry(&tpak_key, &pack.tpak_bytes)
                .and_then(|()| put_with_retry(&tidx_key, &pack.tidx_bytes))
            {
                let mut rem_chunks = pack.raw_chunks;
                let mut rem_dags = pack.raw_dags;
                for rest in iter {
                    rem_chunks.extend(rest.raw_chunks);
                    rem_dags.extend(rest.raw_dags);
                }
                self.chunks = rem_chunks;
                self.dags = rem_dags;
                return Err(Box::new((e, self)));
            }
            puts_issued += 2;
            loaded_packs.push((pack.pack_id, pack.chunk_locs, pack.dag_locs));
        }

        Ok(UploadedRemoteMerkleBatch {
            packs_uploaded: loaded_packs.len(),
            puts_issued,
            next_pack_id: cur_pack_id,
            pub_pack_id: self.pub_pack_id,
            pub_pack_offset: self.pub_pack_offset,
            pub_dag_offset: self.pub_dag_offset,
            loaded_packs,
        })
    }
}

pub struct MerkleDagStore {
    dir: PathBuf,
    active_pack_id: u32,
    active_pack: File,
    active_pack_len: u64,
    pack_dirty: bool,
    dag_log: File,
    pending_dag_buf: Vec<u8>,
    index: Arc<RwLock<MerkleReadIndex>>,
    chunk_disk_idx: Arc<DiskHashIndex<CHUNK_LOC_VSIZE>>,
    node_disk_idx: Arc<DiskHashIndex<DAG_NODE_VSIZE>>,
    max_ram_index_entries: usize,
    key_ring: Option<KeyRing>,
    compression_profile: CompressionProfile,
    /// Optional remote ObjectStore + prefix for stateless S3-primary batched `.tpak`/`.tidx` chunks & DAG nodes!
    remote_store: Option<(Arc<dyn ObjectStore>, String)>,
    remote_packs: Arc<RwLock<RemotePackDirectory>>,
    next_remote_pack_id: u32,
    remote_published_pack_id: u32,
    remote_published_pack_offset: u64,
    remote_published_dag_offset: u64,
    pending_remote_chunks: Vec<(Hash256, Vec<u8>)>,
    pending_remote_dags: Vec<(Hash256, [u8; 109])>,
    pub stats: MerkleDagStats,
}

impl MerkleDagStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_keyring(dir, None)
    }

    pub fn open_with_encryption(
        dir: impl AsRef<Path>,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_with_keyring(dir, KeyRing::from_optional_key(encryption_key))
    }

    pub fn open_with_keyring(
        dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        Self::open_with_max_ram_index_entries(dir, key_ring, DEFAULT_MAX_RAM_INDEX_ENTRIES)
    }

    /// Open a `MerkleDagStore` with an explicit upper bound on hot in-RAM index entries
    /// (`chunks.len() + nodes.len() <= max_ram_index_entries`). Cold entries spill transparently
    /// into 64-partition disk-backed `DiskHashIndex`es under `<dir>/merkle_idx/{chunks,nodes}`,
    /// and a valid `merkle_idx/checkpoint.meta` enables O(tail) fast boot by seeking directly
    /// past already-indexed packfiles and `dag_nodes.log` offsets!
    pub fn open_with_max_ram_index_entries(
        dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
        max_ram_index_entries: usize,
    ) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let max_ram = max_ram_index_entries.max(1);
        let idx_root = dir.join("merkle_idx");
        let chunk_disk_idx = Arc::new(DiskHashIndex::<CHUNK_LOC_VSIZE>::open(
            idx_root.join("chunks"),
            DEFAULT_DISK_INDEX_CACHE_BYTES,
        )?);
        let node_disk_idx = Arc::new(DiskHashIndex::<DAG_NODE_VSIZE>::open(
            idx_root.join("nodes"),
            DEFAULT_DISK_INDEX_CACHE_BYTES,
        )?);

        let mut chunks: HashMap<Hash256, ChunkLocation> = HashMap::new();
        let mut stats = MerkleDagStats::default();

        let mut pack_ids = list_pack_ids(&dir)?;
        pack_ids.sort_unstable();
        let dag_path = dir.join("dag_nodes.log");
        let dag_disk_len = if dag_path.exists() {
            fs::metadata(&dag_path)?.len()
        } else {
            0
        };

        // Check for valid CRC32C-verified `merkle_idx/checkpoint.meta` for O(tail) fast boot!
        let valid_checkpoint = read_checkpoint_meta(&dir).filter(|cp| {
            let has_disk_entries =
                chunk_disk_idx.disk_entry_count() > 0 || node_disk_idx.disk_entry_count() > 0;
            let offsets_zero = cp.indexed_pack_offset == 0 && cp.indexed_dag_offset == 0;
            if !has_disk_entries && !offsets_zero {
                return false;
            }
            if cp.indexed_dag_offset > dag_disk_len {
                return false;
            }
            if cp.indexed_pack_id == 0 {
                return cp.indexed_pack_offset == 0;
            }
            let p = pack_path(&dir, cp.indexed_pack_id);
            match fs::metadata(&p) {
                Ok(m) => cp.indexed_pack_offset <= m.len(),
                Err(_) => cp.indexed_pack_id == 1 && cp.indexed_pack_offset == 0 && pack_ids.is_empty(),
            }
        });

        let mut replayed_log_bytes = 0u64;
        if let Some(cp) = valid_checkpoint {
            stats.total_physical_bytes = cp.total_physical_bytes;
            stats.total_logical_bytes = cp.total_logical_bytes;
        }

        // Scan existing packfiles (skipping packs & offsets already checkpointed in `DiskHashIndex`!).
        for (idx, &pid) in pack_ids.iter().enumerate() {
            let is_last = idx + 1 == pack_ids.len();
            if let Some(cp) = valid_checkpoint {
                if pid < cp.indexed_pack_id {
                    continue;
                }
                let start_offset = if pid == cp.indexed_pack_id {
                    cp.indexed_pack_offset
                } else {
                    0
                };
                replayed_log_bytes = replayed_log_bytes.saturating_add(
                    scan_packfile_from_offset(
                        &dir,
                        pid,
                        is_last,
                        start_offset,
                        &mut chunks,
                        &chunk_disk_idx,
                        max_ram,
                        &mut stats,
                    )?,
                );
            } else {
                replayed_log_bytes = replayed_log_bytes.saturating_add(scan_packfile_from_offset(
                    &dir,
                    pid,
                    is_last,
                    0,
                    &mut chunks,
                    &chunk_disk_idx,
                    max_ram,
                    &mut stats,
                )?);
            }
        }

        let (active_pack_id, active_pack, active_pack_len) = if let Some(&last_id) = pack_ids.last()
        {
            let p = pack_path(&dir, last_id);
            let mut f = OpenOptions::new().read(true).write(true).open(&p)?;
            let len = f.seek(SeekFrom::End(0))?;
            (last_id, f, len)
        } else {
            let p = pack_path(&dir, 1);
            let f = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&p)?;
            (1, f, 0)
        };

        // Load Merkle-DAG nodes log (seeking directly past `indexed_dag_offset` when checkpointed!).
        let mut nodes: HashMap<Hash256, DagNode> = HashMap::new();
        if dag_path.exists() {
            let dag_start_offset = valid_checkpoint.map_or(0, |cp| cp.indexed_dag_offset);
            let (dag_records, dag_replayed) = load_dag_nodes_from_offset(
                &dag_path,
                dag_start_offset,
                &mut nodes,
                &mut chunks,
                &chunk_disk_idx,
                &node_disk_idx,
                max_ram,
            )?;
            stats.total_physical_bytes += dag_records * 109;
            replayed_log_bytes = replayed_log_bytes.saturating_add(dag_replayed);
        }
        if chunks.len().saturating_add(nodes.len()) > max_ram {
            spill_maps_to_disk(&mut chunks, &mut nodes, &chunk_disk_idx, &node_disk_idx, max_ram)?;
        }

        let disk_chunks = chunk_disk_idx.disk_entry_count();
        let disk_nodes = node_disk_idx.disk_entry_count();
        stats.unique_chunks = (disk_chunks as usize).saturating_add(chunks.len());
        stats.unique_dag_nodes = (disk_nodes as usize).saturating_add(nodes.len());
        stats.ram_index_entries = chunks.len().saturating_add(nodes.len());
        stats.disk_index_entries = disk_chunks.saturating_add(disk_nodes);
        stats.replayed_log_bytes = replayed_log_bytes;

        let dag_log = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&dag_path)?;

        Ok(Self {
            dir,
            active_pack_id,
            active_pack,
            active_pack_len,
            pack_dirty: false,
            dag_log,
            pending_dag_buf: Vec::with_capacity(16 * 1024),
            index: Arc::new(RwLock::new(MerkleReadIndex {
                chunks,
                nodes,
                blob_cache: HashMap::new(),
                lru_tick: 0,
                cache_bytes: 0,
                max_cache_entries: 4096,
                max_cache_bytes: 64 * 1024 * 1024,
            })),
            chunk_disk_idx,
            node_disk_idx,
            max_ram_index_entries: max_ram,
            key_ring,
            compression_profile: CompressionProfile::Balanced,
            remote_store: None,
            remote_packs: Arc::new(RwLock::new(RemotePackDirectory::default())),
            next_remote_pack_id: 1,
            remote_published_pack_id: 0,
            remote_published_pack_offset: 0,
            remote_published_dag_offset: 0,
            pending_remote_chunks: Vec::new(),
            pending_remote_dags: Vec::new(),
            stats,
        })
    }

    /// Bytes of packfiles + `dag_nodes.log` replayed during `MerkleDagStore::open`
    /// (`0` when booted from an up-to-date `merkle_idx/checkpoint.meta`!).
    pub fn replayed_log_bytes(&self) -> u64 {
        self.stats.replayed_log_bytes
    }

    /// Builder method configuring the upper bound on in-RAM hot index entries (immediately spills
    /// excess hot entries to the disk-backed 64-partition index if already above `max_entries`).
    pub fn with_max_ram_index_entries(mut self, max_entries: usize) -> Self {
        let _ = self.set_max_ram_index_entries(max_entries);
        self
    }

    /// Dynamically adjust `max_ram_index_entries`, spilling excess entries to disk immediately.
    pub fn set_max_ram_index_entries(&mut self, max_entries: usize) -> Result<()> {
        self.max_ram_index_entries = max_entries.max(1);
        self.spill_if_needed()
    }

    pub fn max_ram_index_entries(&self) -> usize {
        self.max_ram_index_entries
    }

    /// Current number of chunk + DAG node index entries held in hot RAM.
    pub fn ram_index_entries(&self) -> usize {
        self.index
            .read()
            .map(|idx| idx.chunks.len().saturating_add(idx.nodes.len()))
            .unwrap_or(self.stats.ram_index_entries)
    }

    /// Total number of chunk + DAG node index entries spilled to the 64-partition `DiskHashIndex`.
    pub fn disk_index_entries(&self) -> u64 {
        self.chunk_disk_idx
            .disk_entry_count()
            .saturating_add(self.node_disk_idx.disk_entry_count())
    }

    /// Force-spill all current hot RAM index entries into `DiskHashIndex`es and atomically persist
    /// `merkle_idx/checkpoint.meta` so subsequent `MerkleDagStore::open` seeks directly past all
    /// indexed bytes (`O(tail)` fast boot)!
    pub fn spill_ram_index_to_disk(&mut self) -> Result<()> {
        // Ensure active packfile and pending DAG buffer are flushed to disk BEFORE checkpointing
        // offsets so `checkpoint.meta` NEVER points ahead of durable log bytes!
        self.flush_local_batch(true)?;

        let (chunk_batch, node_batch) = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let cb: Vec<([u8; 32], [u8; CHUNK_LOC_VSIZE])> = idx
                .chunks
                .iter()
                .map(|(h, loc)| (h.0, loc.encode_fixed()))
                .collect();
            let nb: Vec<([u8; 32], [u8; DAG_NODE_VSIZE])> = idx
                .nodes
                .iter()
                .map(|(h, node)| (h.0, node.encode_fixed()))
                .collect();
            (cb, nb)
        };
        // Crash/concurrency safety: write to DiskHashIndex FIRST while entries are still in hot RAM,
        // so concurrent lock-free readers NEVER miss a key during spill!
        if !chunk_batch.is_empty() {
            self.chunk_disk_idx.insert_batch(&chunk_batch)?;
        }
        if !node_batch.is_empty() {
            self.node_disk_idx.insert_batch(&node_batch)?;
        }
        let (ram_chunks, ram_nodes) = {
            let mut idx_w = self
                .index
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            for (k, _) in &chunk_batch {
                idx_w.chunks.remove(&Hash256(*k));
            }
            for (k, _) in &node_batch {
                idx_w.nodes.remove(&Hash256(*k));
            }
            let target_cap = self.max_ram_index_entries.min(4_096);
            if idx_w.chunks.capacity() > target_cap.saturating_mul(2) {
                idx_w.chunks.shrink_to(target_cap);
            }
            if idx_w.nodes.capacity() > target_cap.saturating_mul(2) {
                idx_w.nodes.shrink_to(target_cap);
            }
            (idx_w.chunks.len(), idx_w.nodes.len())
        };
        self.refresh_index_stats(ram_chunks, ram_nodes);

        // Atomically persist `merkle_idx/checkpoint.meta` (temp + fsync + rename + CRC32C)
        // when all hot entries have been committed to `DiskHashIndex`!
        if ram_chunks == 0 && ram_nodes == 0 {
            let dag_len = self.dag_log.metadata().map(|m| m.len()).unwrap_or(0);
            write_checkpoint_meta(
                &self.dir,
                &MerkleIndexCheckpoint {
                    indexed_pack_id: self.active_pack_id,
                    indexed_pack_offset: self.active_pack_len,
                    indexed_dag_offset: dag_len,
                    total_physical_bytes: self.stats.total_physical_bytes,
                    total_logical_bytes: self.stats.total_logical_bytes,
                },
            )?;
        }
        Ok(())
    }

    fn spill_if_needed(&mut self) -> Result<()> {
        let ram_len = {
            let idx = self
                .index
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            idx.chunks.len().saturating_add(idx.nodes.len())
        };
        if ram_len > self.max_ram_index_entries {
            self.spill_ram_index_to_disk()?;
        }
        Ok(())
    }

    fn refresh_index_stats(&mut self, ram_chunks: usize, ram_nodes: usize) {
        let disk_chunks = self.chunk_disk_idx.disk_entry_count();
        let disk_nodes = self.node_disk_idx.disk_entry_count();
        self.stats.unique_chunks = (disk_chunks as usize).saturating_add(ram_chunks);
        self.stats.unique_dag_nodes = (disk_nodes as usize).saturating_add(ram_nodes);
        self.stats.ram_index_entries = ram_chunks.saturating_add(ram_nodes);
        self.stats.disk_index_entries = disk_chunks.saturating_add(disk_nodes);
    }

    fn contains_chunk(&self, hash: &Hash256) -> Result<bool> {
        let in_ram = self
            .index
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .chunks
            .contains_key(hash);
        if in_ram {
            return Ok(true);
        }
        self.chunk_disk_idx.contains(&hash.0)
    }

    fn contains_node(&self, hash: &Hash256) -> Result<bool> {
        let in_ram = self
            .index
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .nodes
            .contains_key(hash);
        if in_ram {
            return Ok(true);
        }
        self.node_disk_idx.contains(&hash.0)
    }

    pub fn with_profile(mut self, profile: CompressionProfile) -> Self {
        self.compression_profile = profile;
        self
    }

    pub fn set_compression_profile(&mut self, profile: CompressionProfile) {
        self.compression_profile = profile;
    }

    pub fn compression_profile(&self) -> CompressionProfile {
        self.compression_profile
    }

    /// Obtain a lightweight lock-free `MerkleReadHandle` so queries can drop `DbInner` read lock
    /// BEFORE performing local packfile, disk-index, or remote S3 Merkle-DAG hydration!
    pub fn read_handle(&self) -> MerkleReadHandle {
        MerkleReadHandle {
            dir: self.dir.clone(),
            index: self.index.clone(),
            chunk_disk_idx: self.chunk_disk_idx.clone(),
            node_disk_idx: self.node_disk_idx.clone(),
            key_ring: self.key_ring.clone(),
            remote_store: self.remote_store.clone(),
            remote_packs: self.remote_packs.clone(),
        }
    }

    /// Convenience alias for `intern_blob`.
    pub fn put_chunk_bytes(&mut self, data: &[u8]) -> Result<Hash256> {
        self.intern_blob(data)
    }

    /// Convenience alias for `read_blob`.
    pub fn get_chunk_bytes(&self, hash: Hash256) -> Result<Vec<u8>> {
        self.read_blob(hash)
    }

    /// Look up a single `DagNode` across hot RAM index -> 64-partition `DiskHashIndex`.
    pub fn get_dag_node(&self, hash: Hash256) -> Result<Option<DagNode>> {
        self.read_handle().get_dag_node(hash)
    }

    /// Explicitly insert a `DagNode` into the Merkle-DAG log and bounded hot/disk index.
    pub fn put_dag_node(
        &mut self,
        parent_hash: Option<Hash256>,
        chunk_hash: Hash256,
        depth: u32,
        approx_tokens: u32,
    ) -> Result<DagNode> {
        let mut nh = Blake3Hasher::new();
        nh.update(&[0x01]);
        nh.update(&parent_hash.unwrap_or(Hash256::ZERO).0);
        nh.update(&chunk_hash.0);
        let node_hash = Hash256(nh.finalize());

        if let Some(existing) = self.get_dag_node(node_hash)? {
            return Ok(existing);
        }
        let node = DagNode {
            node_hash,
            parent_hash,
            chunk_hash,
            depth,
            approx_tokens,
        };
        self.append_dag_node(&node)?;
        let (ram_chunks, ram_nodes) = {
            let mut idx_w = self
                .index
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            idx_w.nodes.insert(node_hash, node);
            (idx_w.chunks.len(), idx_w.nodes.len())
        };
        self.refresh_index_stats(ram_chunks, ram_nodes);
        self.spill_if_needed()?;
        Ok(node)
    }

    /// Attach a remote `ObjectStore` + prefix so chunks & DAG nodes are published as batched 64 MiB
    /// `.tpak` + `.tidx` packfiles (`{prefix}/merkle/packs/pack_{id:08}.{tpak,tidx}`) and readable
    /// by stateless pods via byte-range GETs (with legacy `.blk`/`.dag` read fallback)!
    pub fn attach_remote_store(&mut self, store: Arc<dyn ObjectStore>, prefix: impl Into<String>) {
        let clean = prefix.into().trim_matches('/').to_string();
        let eff_prefix = if clean.is_empty() {
            "trajectdb".to_string()
        } else {
            clean
        };
        // Discover highest existing remote pack ID so restarts never overwrite sealed remote packs.
        if let Ok(keys) = store.list(&format!("{eff_prefix}/merkle/packs/")) {
            let max_id = keys
                .iter()
                .filter_map(|k| {
                    parse_remote_pack_id_from_key(k, ".tidx")
                        .or_else(|| parse_remote_pack_id_from_key(k, ".tpak"))
                })
                .max()
                .unwrap_or(0);
            self.next_remote_pack_id = self.next_remote_pack_id.max(max_id.saturating_add(1));
        }
        self.remote_store = Some((store, eff_prefix));
    }

    pub fn set_key_ring(&mut self, key_ring: Option<KeyRing>) {
        self.key_ring = key_ring;
    }

    /// Intern an arbitrary payload blob (output text, tool args, tool result, multimodal asset).
    pub fn intern_blob(&mut self, data: &[u8]) -> Result<Hash256> {
        let (hash, _, _) = self.intern_blob_with_dedup(data)?;
        Ok(hash)
    }

    /// Intern a payload blob and return `(hash, was_deduplicated, newly_written_physical_bytes)`.
    pub fn intern_blob_with_dedup(&mut self, data: &[u8]) -> Result<(Hash256, bool, u64)> {
        let mut h = Blake3Hasher::new();
        h.update(&[0x00]);
        h.update(data);
        let hash = Hash256(h.finalize());

        self.stats.total_logical_bytes += data.len() as u64;
        if self.contains_chunk(&hash)? {
            return Ok((hash, true, 0));
        }
        let phys_before = self.stats.total_physical_bytes;
        self.write_chunk(hash, data)?;
        let phys_delta = self.stats.total_physical_bytes.saturating_sub(phys_before);
        Ok((hash, false, phys_delta))
    }

    /// Read and decompress a content-addressed blob (falls back to remote ObjectStore in stateless mode!).
    pub fn read_blob(&self, hash: Hash256) -> Result<Vec<u8>> {
        self.read_handle().read_blob(hash)
    }

    /// Inspect the `TC01` lossless codec tag stored on disk for a local unencrypted chunk.
    pub fn chunk_codec(&self, hash: Hash256) -> Result<Option<CompressionCodec>> {
        if self.key_ring.is_some() {
            return Ok(None);
        }
        let Some(loc) = self.read_handle().lookup_chunk_location(hash)? else {
            return Ok(None);
        };
        if (loc.compressed_len as usize) < FRAME_HEADER_LEN {
            return Ok(None);
        }
        let mut f = File::open(pack_path(&self.dir, loc.pack_id))?;
        f.seek(SeekFrom::Start(loc.offset + 44))?;
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        f.read_exact(&mut hdr)?;
        Ok(frame_codec(&hdr))
    }

    /// Store an arbitrary multimodal blob with shift-invariant **FastCDC** content-defined chunking
    /// (`4 KiB / 16 KiB / 64 KiB`, or single chunk when `<= 16 KiB`), automatic magic-byte bypass for
    /// already-compressed media, content-addressed deduplication, and an `FM01` manifest keyed by
    /// `BLAKE3(0x02 || data)`.
    pub fn put_blob_fastcdc(&mut self, data: &[u8]) -> Result<StoredBlobInfo> {
        let mut h = Blake3Hasher::new();
        h.update(&[0x02]);
        h.update(data);
        let blob_hash = Hash256(h.finalize());

        let media_fmt = detect_media_format(data);
        let ranges: Vec<(usize, usize)> = if data.is_empty() {
            Vec::new()
        } else if data.len() <= FASTCDC_AVG_CHUNK {
            vec![(0, data.len())]
        } else {
            fastcdc_split(
                data,
                FASTCDC_MIN_CHUNK,
                FASTCDC_AVG_CHUNK,
                FASTCDC_MAX_CHUNK,
            )
        };

        let mut chunk_hashes = Vec::with_capacity(ranges.len());
        let mut deduped_chunks = 0usize;
        let mut stored_bytes = 0u64;

        for (off, len) in ranges {
            let slice = &data[off..off + len];
            let mut ch = Blake3Hasher::new();
            ch.update(&[0x00]);
            ch.update(slice);
            let chunk_hash = Hash256(ch.finalize());

            self.stats.total_logical_bytes += len as u64;
            let exists = self.contains_chunk(&chunk_hash)?;
            if exists {
                deduped_chunks += 1;
            } else if media_fmt.is_already_compressed() {
                stored_bytes += self.write_chunk_raw_passthrough(chunk_hash, slice)?;
            } else {
                let compressed = encode_blob_lossless(slice, self.compression_profile);
                stored_bytes += self.write_chunk_compressed(chunk_hash, slice, compressed)?;
            }
            chunk_hashes.push(chunk_hash);
        }

        // Persist compact FM01 manifest keyed by `blob_hash` for automatic restart durability
        let manifest_exists = self.contains_chunk(&blob_hash)?;
        if !manifest_exists {
            let mut manifest = Vec::with_capacity(16 + chunk_hashes.len() * 32);
            manifest.extend_from_slice(FASTCDC_MANIFEST_MAGIC);
            manifest.extend_from_slice(&(data.len() as u64).to_le_bytes());
            let chunk_count_u32 = u32::try_from(chunk_hashes.len())
                .map_err(|_| DbError::PayloadTooLarge("FastCDC chunk count exceeds u32::MAX".into()))?;
            manifest.extend_from_slice(&chunk_count_u32.to_le_bytes());
            for ch in &chunk_hashes {
                manifest.extend_from_slice(&ch.0);
            }
            stored_bytes += self.write_chunk_raw_passthrough(blob_hash, &manifest)?;
        }

        Ok(StoredBlobInfo {
            blob_hash,
            raw_bytes: data.len() as u64,
            stored_bytes,
            chunk_count: chunk_hashes.len(),
            deduped_chunks,
            media_format: media_format_str(media_fmt),
        })
    }

    /// Reconstruct a FastCDC multimodal blob by `blob_hash`, enforcing `raw_len <= max_bytes`
    /// BEFORE allocation.
    pub fn get_blob_fastcdc(
        &self,
        blob_hash: &Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        self.read_handle().get_blob_fastcdc(blob_hash, max_bytes)
    }

    /// Store raw pixels 100% bit-exact losslessly as either a `TI01` keyframe (`YCoCg-R` + adaptive
    /// PNG spatial predictors + `TC01`) or a compact `FD01`/`TD01` temporal frame delta when
    /// `prev_frame_hash` is provided, chain depth `< 32`, dimensions/format match, and the delta is
    /// strictly smaller than the keyframe. Keyed by `BLAKE3(0x03 || width || height || fmt || pixels)`.
    pub fn put_raw_image_lossless(
        &mut self,
        width: u32,
        height: u32,
        fmt: PixelFormat,
        pixels: &[u8],
        prev_frame_hash: Option<&Hash256>,
    ) -> Result<StoredImageInfo> {
        // Validate dimensions/buffer and encode lossless TI01 keyframe
        let keyframe = encode_raw_image_lossless(width, height, fmt, pixels, self.compression_profile)?;

        let mut hasher = Blake3Hasher::new();
        hasher.update(&[0x03]);
        hasher.update(&width.to_le_bytes());
        hasher.update(&height.to_le_bytes());
        hasher.update(&[fmt as u8]);
        hasher.update(pixels);
        let media_hash = Hash256(hasher.finalize());

        self.stats.total_logical_bytes += pixels.len() as u64;

        // Deduplicate identical frames (and guarantee zero self-reference delta cycles!)
        let already_exists = self.contains_chunk(&media_hash)?;
        if already_exists {
            let existing = self.read_blob(media_hash)?;
            let is_delta = existing.len() >= IMAGE_DELTA_ENVELOPE_HEADER_LEN
                && &existing[..4] == IMAGE_DELTA_ENVELOPE_MAGIC;
            let codec = image_codec_label(&existing, is_delta);
            return Ok(StoredImageInfo {
                media_hash,
                raw_bytes: pixels.len() as u64,
                stored_bytes: existing.len() as u64,
                codec,
                is_delta,
            });
        }

        let mut chosen = keyframe;
        let mut is_delta = false;

        if let Some(&prev_hash) = prev_frame_hash
            && prev_hash != media_hash
            && let Some(prev_raw) = self.read_handle().read_blob_optional(prev_hash)?
        {
            let prev_depth: Option<u8> = if prev_raw.len() >= IMAGE_HEADER_LEN
                && &prev_raw[..4] == IMAGE_MAGIC
            {
                Some(0)
            } else if prev_raw.len() >= IMAGE_DELTA_ENVELOPE_HEADER_LEN
                && &prev_raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC
            {
                Some(prev_raw[36])
            } else {
                None
            };

            if let Some(pd) = prev_depth
                && (pd as usize) < MAX_IMAGE_DELTA_DEPTH
                && let Ok(Some(prev_img)) =
                    self.read_handle().get_raw_image_lossless(&prev_hash, MAX_IMAGE_PIXELS)
                && prev_img.width == width
                && prev_img.height == height
                && prev_img.format == fmt
            {
                let td01 = encode_frame_delta_lossless(
                    &prev_img.pixels,
                    pixels,
                    self.compression_profile,
                )?;
                let fd01_len = IMAGE_DELTA_ENVELOPE_HEADER_LEN + td01.len();
                if fd01_len < chosen.len() {
                    let mut fd01 = Vec::with_capacity(fd01_len);
                    fd01.extend_from_slice(IMAGE_DELTA_ENVELOPE_MAGIC);
                    fd01.extend_from_slice(&prev_hash.0);
                    fd01.push(pd + 1);
                    fd01.extend_from_slice(&width.to_le_bytes());
                    fd01.extend_from_slice(&height.to_le_bytes());
                    fd01.push(fmt as u8);
                    fd01.extend_from_slice(&td01);
                    chosen = fd01;
                    is_delta = true;
                }
            }
        }

        let codec = image_codec_label(&chosen, is_delta);
        let stored_bytes = chosen.len() as u64;
        self.write_chunk_raw_passthrough(media_hash, &chosen)?;

        Ok(StoredImageInfo {
            media_hash,
            raw_bytes: pixels.len() as u64,
            stored_bytes,
            codec,
            is_delta,
        })
    }

    /// Reconstruct a bit-exact lossless raw image (iteratively resolving any `FD01` delta chain
    /// with strict max depth `<= 32`).
    pub fn get_raw_image_lossless(
        &self,
        media_hash: &Hash256,
        max_pixels: usize,
    ) -> Result<Option<DecodedRawImage>> {
        self.read_handle()
            .get_raw_image_lossless(media_hash, max_pixels)
    }

    /// Intern an ordered conversation history into the Merkle-DAG, returning `(head_hash, depth)`.
    /// Shared prefixes across turns or across different agents require zero duplicate payload writes!
    pub fn intern_messages(&mut self, messages: &[ChatMessage]) -> Result<(Option<Hash256>, u32)> {
        if messages.is_empty() {
            return Ok((None, 0));
        }
        let mut parent: Option<Hash256> = None;
        for (idx, msg) in messages.iter().enumerate() {
            let bytes = msg.canonical_bytes();
            let tokens = approx_tokens(&msg.content) as u32 + 4;
            let mut ch = Blake3Hasher::new();
            ch.update(&[0x00]);
            ch.update(&bytes);
            let chunk_hash = Hash256(ch.finalize());

            self.stats.total_message_refs += 1;
            self.stats.total_logical_bytes += bytes.len() as u64;
            let has_chunk = self.contains_chunk(&chunk_hash)?;
            if has_chunk {
                self.stats.deduplicated_message_refs += 1;
            } else {
                self.write_chunk(chunk_hash, &bytes)?;
            }

            let mut nh = Blake3Hasher::new();
            nh.update(&[0x01]);
            nh.update(&parent.unwrap_or(Hash256::ZERO).0);
            nh.update(&chunk_hash.0);
            let node_hash = Hash256(nh.finalize());

            let has_node = self.contains_node(&node_hash)?;
            if !has_node {
                let node = DagNode {
                    node_hash,
                    parent_hash: parent,
                    chunk_hash,
                    depth: (idx + 1) as u32,
                    approx_tokens: tokens,
                };
                self.append_dag_node(&node)?;
                let (ram_chunks, ram_nodes) = {
                    let mut idx_w = self
                        .index
                        .write()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    idx_w.nodes.insert(node_hash, node);
                    (idx_w.chunks.len(), idx_w.nodes.len())
                };
                self.refresh_index_stats(ram_chunks, ram_nodes);
                self.spill_if_needed()?;
            }
            parent = Some(node_hash);
        }
        // Flush all staged DAG node records in ONE batched syscall (zero per-message fsyncs!)
        self.flush_batch(false)?;
        Ok((parent, messages.len() as u32))
    }

    /// Reconstruct the full chronological `Vec<ChatMessage>` from a Merkle-DAG head hash.
    pub fn reconstruct_messages(&self, head: Hash256) -> Result<Vec<ChatMessage>> {
        self.read_handle().reconstruct_messages(head)
    }

    /// Get ordered list of `DagNode`s from root to `head` (no blob I/O needed!).
    pub fn node_chain(&self, head: Hash256) -> Result<Vec<DagNode>> {
        self.read_handle().node_chain(head)
    }

    /// Analyze prompt-cache reuse and detect exact prefix-cache invalidations across an agent trace!
    /// Operates directly on the 80-byte Merkle-DAG node graph without decompressing message bodies.
    pub fn analyze_prefix_reuse(&self, turns: &[(SpanId, u32, Hash256)]) -> Result<PromptCacheReport> {
        let mut steps = Vec::with_capacity(turns.len());
        let mut prev_chain: Vec<DagNode> = Vec::new();
        let mut total_prompt_tokens = 0u64;
        let mut total_reusable_tokens = 0u64;
        let mut cache_bust_count = 0usize;

        for (i, &(span_id, step_index, head)) in turns.iter().enumerate() {
            let chain = self.node_chain(head)?;
            let turn_tokens: u64 = chain.iter().map(|n| n.approx_tokens as u64).sum();
            total_prompt_tokens += turn_tokens;

            if i == 0 {
                steps.push(CacheStepDiagnosis {
                    span_id,
                    step_index,
                    total_messages: chain.len() as u32,
                    total_tokens: turn_tokens,
                    shared_prefix_messages: 0,
                    shared_prefix_tokens: 0,
                    cache_hit_rate: 0.0,
                    cache_busted: false,
                    bust_reason: None,
                    invalidated_tokens: 0,
                });
                prev_chain = chain;
                continue;
            }

            let min_len = prev_chain.len().min(chain.len());
            let mut shared = 0usize;
            while shared < min_len && prev_chain[shared].node_hash == chain[shared].node_hash {
                shared += 1;
            }
            let shared_tokens: u64 = chain[..shared].iter().map(|n| n.approx_tokens as u64).sum();
            let prev_tokens: u64 = prev_chain.iter().map(|n| n.approx_tokens as u64).sum();
            total_reusable_tokens += shared_tokens;

            let cache_hit_rate = if turn_tokens > 0 {
                (shared_tokens as f64) / (turn_tokens as f64)
            } else {
                0.0
            };

            // A cache bust occurs when the new turn failed to preserve the entire previous prompt prefix
            let cache_busted = shared < prev_chain.len();
            let invalidated_tokens = prev_tokens.saturating_sub(shared_tokens);
            let bust_reason = if cache_busted {
                cache_bust_count += 1;
                if shared == 0 {
                    Some(format!(
                        "Prefix diverged at message[0] (system prompt or root context mutated); invalidated ~{invalidated_tokens} cached tokens"
                    ))
                } else if chain.len() < prev_chain.len() {
                    Some(format!(
                        "History truncated/summarized at message[{shared}] ({} -> {} msgs); invalidated ~{invalidated_tokens} cached tokens",
                        prev_chain.len(),
                        chain.len()
                    ))
                } else {
                    Some(format!(
                        "Earlier turn rewritten at message[{shared}]; invalidated ~{invalidated_tokens} cached tokens"
                    ))
                }
            } else {
                None
            };

            steps.push(CacheStepDiagnosis {
                span_id,
                step_index,
                total_messages: chain.len() as u32,
                total_tokens: turn_tokens,
                shared_prefix_messages: shared as u32,
                shared_prefix_tokens: shared_tokens,
                cache_hit_rate,
                cache_busted,
                bust_reason,
                invalidated_tokens,
            });
            prev_chain = chain;
        }

        let overall_rate = if total_prompt_tokens > 0 {
            (total_reusable_tokens as f64) / (total_prompt_tokens as f64)
        } else {
            0.0
        };

        Ok(PromptCacheReport {
            turns_analyzed: turns.len(),
            total_prompt_tokens,
            total_reusable_prefix_tokens: total_reusable_tokens,
            overall_prefix_reuse_rate: overall_rate,
            cache_bust_count,
            steps,
        })
    }

    /// Flush local staged DAG nodes & optionally fsync local `active_pack` strictly BEFORE `dag_log`
    /// WITHOUT performing any remote `ObjectStore` network I/O (safe under DB write lock!).
    pub fn flush_local_batch(&mut self, sync: bool) -> Result<()> {
        if sync && self.pack_dirty {
            self.active_pack.sync_data()?;
            self.pack_dirty = false;
        }
        if !self.pending_dag_buf.is_empty() {
            let orig_len = self.dag_log.metadata()?.len();
            let write_res = self
                .dag_log
                .write_all(&self.pending_dag_buf)
                .and_then(|_| if sync { self.dag_log.sync_data() } else { Ok(()) });
            if let Err(e) = write_res {
                let _ = self.dag_log.set_len(orig_len);
                let _ = self.dag_log.seek(SeekFrom::End(0));
                return Err(e.into());
            }
            self.pending_dag_buf.clear();
        } else if sync {
            self.dag_log.sync_data()?;
        }
        Ok(())
    }

    /// Fsync local packfile + `dag_nodes.log` ONLY (zero S3 network I/O; used in Phase 1 of
    /// off-lock `TrajectDb::flush()` before releasing the global DB write lock!).
    pub fn sync_local_only(&mut self) -> Result<()> {
        self.flush_local_batch(true)
    }

    /// Collect all unpublished remote chunks & DAG nodes into a `PendingRemoteMerkleBatch`
    /// under a brief lock so the caller can release the DB lock BEFORE uploading `.tpak` + `.tidx`
    /// packfiles to `ObjectStore`!
    pub fn take_pending_remote_batch(&mut self) -> Result<Option<PendingRemoteMerkleBatch>> {
        let Some((store, prefix)) = self.remote_store.clone() else {
            return Ok(None);
        };
        let dag_len = self.dag_log.metadata().map(|m| m.len()).unwrap_or(0);
        let mut chunks = std::mem::take(&mut self.pending_remote_chunks);
        let mut dags = std::mem::take(&mut self.pending_remote_dags);

        // Also support the case where local chunks/DAGs were written BEFORE `attach_remote_store`
        // was called: scan only local bytes beyond the last published watermark!
        if chunks.is_empty()
            && (self.active_pack_id > self.remote_published_pack_id
                || (self.active_pack_id == self.remote_published_pack_id
                    && self.active_pack_len > self.remote_published_pack_offset))
        {
            let mut pack_ids = list_pack_ids(&self.dir)?;
            pack_ids.sort_unstable();
            for pid in pack_ids {
                if pid < self.remote_published_pack_id {
                    continue;
                }
                let start_off = if pid == self.remote_published_pack_id {
                    self.remote_published_pack_offset
                } else {
                    0
                };
                read_raw_chunks_from_pack(&self.dir, pid, start_off, &mut chunks)?;
            }
        }
        if dags.is_empty() && dag_len > self.remote_published_dag_offset {
            let dag_path = self.dir.join("dag_nodes.log");
            if dag_path.exists() {
                read_raw_dags_from_log(&dag_path, self.remote_published_dag_offset, &mut dags)?;
            }
        }

        if chunks.is_empty() && dags.is_empty() {
            return Ok(None);
        }

        let total_bytes: usize = chunks.iter().map(|(_, b)| b.len()).sum::<usize>()
            + dags.len().saturating_mul(109);
        let est_packs = (total_bytes / MAX_REMOTE_TPAK_BYTES).saturating_add(1) as u32;
        let first_pack_id = self.next_remote_pack_id.max(1);
        self.next_remote_pack_id = first_pack_id.saturating_add(est_packs);

        Ok(Some(PendingRemoteMerkleBatch {
            store,
            prefix,
            first_pack_id,
            chunks,
            dags,
            pub_pack_id: self.active_pack_id,
            pub_pack_offset: self.active_pack_len,
            pub_dag_offset: dag_len,
        }))
    }

    /// Phase 3 commit after `PendingRemoteMerkleBatch::upload` succeeds off-lock.
    pub fn record_uploaded_remote_batch(&mut self, uploaded: UploadedRemoteMerkleBatch) {
        self.next_remote_pack_id = self.next_remote_pack_id.max(uploaded.next_pack_id);
        if uploaded.pub_pack_id > self.remote_published_pack_id
            || (uploaded.pub_pack_id == self.remote_published_pack_id
                && uploaded.pub_pack_offset > self.remote_published_pack_offset)
        {
            self.remote_published_pack_id = uploaded.pub_pack_id;
            self.remote_published_pack_offset = uploaded.pub_pack_offset;
        }
        self.remote_published_dag_offset = self
            .remote_published_dag_offset
            .max(uploaded.pub_dag_offset);
        if let Ok(mut dir) = self.remote_packs.write() {
            for (pid, chunk_locs, dag_locs) in uploaded.loaded_packs {
                dir.loaded_pack_ids.insert(pid);
                for (h, loc) in chunk_locs {
                    dir.chunks.insert(h, loc);
                }
                for (h, loc) in dag_locs {
                    dir.nodes.insert(h, loc);
                }
            }
        }
    }

    /// Restore any un-uploaded chunks/DAGs if an off-lock remote upload failed so the next flush retries cleanly.
    pub fn restore_failed_remote_batch(&mut self, mut failed: PendingRemoteMerkleBatch) {
        failed.chunks.append(&mut self.pending_remote_chunks);
        self.pending_remote_chunks = failed.chunks;
        failed.dags.append(&mut self.pending_remote_dags);
        self.pending_remote_dags = failed.dags;
    }

    /// Publish all pending chunks & DAG nodes to the attached remote `ObjectStore` as batched 64 MiB
    /// `.tpak` + `.tidx` packfiles (2 S3 PUTs per 64 MiB packfile instead of 4,000 individual PUTs!).
    /// Returns the number of remote packfiles uploaded.
    pub fn publish_remote_packs(&mut self) -> Result<usize> {
        self.sync_local_only()?;
        let Some(batch) = self.take_pending_remote_batch()? else {
            return Ok(0);
        };
        match batch.upload() {
            Ok(uploaded) => {
                let n = uploaded.packs_uploaded;
                self.record_uploaded_remote_batch(uploaded);
                Ok(n)
            }
            Err(boxed) => {
                let (e, remaining) = *boxed;
                self.restore_failed_remote_batch(remaining);
                Err(e)
            }
        }
    }

    /// Flush any staged DAG nodes in one batched write syscall, optionally fsyncing `active_pack`
    /// strictly BEFORE `dag_log` for crash-safe pointer ordering, and (when `sync == true` with a
    /// remote store attached) uploading batched 64 MiB `.tpak` + `.tidx` packfiles!
    pub fn flush_batch(&mut self, sync: bool) -> Result<()> {
        self.flush_local_batch(sync)?;
        if sync && self.remote_store.is_some() {
            let _ = self.publish_remote_packs()?;
        }
        Ok(())
    }

    pub fn sync(&mut self) -> Result<()> {
        self.flush_batch(true)
    }

    fn write_chunk(&mut self, hash: Hash256, raw: &[u8]) -> Result<()> {
        let compressed = encode_blob_lossless(raw, self.compression_profile);
        let _ = self.write_chunk_compressed(hash, raw, compressed)?;
        Ok(())
    }

    fn write_chunk_raw_passthrough(&mut self, hash: Hash256, raw: &[u8]) -> Result<u64> {
        let compressed = compress_with_codec(raw, CompressionCodec::Raw);
        self.write_chunk_compressed(hash, raw, compressed)
    }

    fn write_chunk_compressed(
        &mut self,
        hash: Hash256,
        raw: &[u8],
        compressed: Vec<u8>,
    ) -> Result<u64> {
        let comp = if let Some(ref kr) = self.key_ring {
            kr.encrypt(&hash.0, &compressed)?
        } else {
            compressed
        };
        let entry_len = 44 + comp.len() as u64;
        // Rotate packfile at 64 MiB: write compact sorted `.idx` sidecar from sealed packfile + fsync dir!
        if self.active_pack_len + entry_len > 64 * 1024 * 1024 && self.active_pack_len > 0 {
            self.active_pack.sync_data()?;
            self.pack_dirty = false;
            write_pack_idx_from_packfile(&self.dir, self.active_pack_id)?;
            self.active_pack_id += 1;
            let p = pack_path(&self.dir, self.active_pack_id);
            self.active_pack = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(p)?;
            File::open(&self.dir)?.sync_all()?;
            self.active_pack_len = 0;
        }

        let offset = self.active_pack_len;
        let checksum = crc32c(&comp);
        let mut buf = Vec::with_capacity(entry_len as usize);
        buf.extend_from_slice(&hash.0);
        buf.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        buf.extend_from_slice(&checksum.to_le_bytes());
        buf.extend_from_slice(&comp);

        if let Err(e) = self.active_pack.write_all(&buf) {
            let _ = self.active_pack.set_len(offset);
            let _ = self.active_pack.seek(SeekFrom::Start(offset));
            return Err(e.into());
        }
        self.active_pack_len += entry_len;
        self.pack_dirty = true;
        if self.remote_store.is_some() {
            self.pending_remote_chunks.push((hash, buf));
        }

        let (ram_chunks, ram_nodes) = {
            let mut idx_w = self
                .index
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            idx_w.chunks.insert(
                hash,
                ChunkLocation {
                    pack_id: self.active_pack_id,
                    offset,
                    compressed_len: comp.len() as u32,
                    raw_len: raw.len() as u32,
                },
            );
            idx_w.cache_insert(hash, raw.to_vec());
            (idx_w.chunks.len(), idx_w.nodes.len())
        };
        self.stats.total_physical_bytes += entry_len;
        self.refresh_index_stats(ram_chunks, ram_nodes);
        self.spill_if_needed()?;
        Ok(entry_len)
    }

    fn append_dag_node(&mut self, node: &DagNode) -> Result<()> {
        // Fixed 109-byte record: [node_hash:32][has_parent:1][parent_hash:32][chunk_hash:32][depth:4][tokens:4][crc32c:4]
        let mut rec = [0u8; 109];
        rec[0..32].copy_from_slice(&node.node_hash.0);
        match node.parent_hash {
            Some(p) => {
                rec[32] = 1;
                rec[33..65].copy_from_slice(&p.0);
            }
            None => rec[32] = 0,
        }
        rec[65..97].copy_from_slice(&node.chunk_hash.0);
        rec[97..101].copy_from_slice(&node.depth.to_le_bytes());
        rec[101..105].copy_from_slice(&node.approx_tokens.to_le_bytes());
        let crc = crc32c(&rec[0..105]);
        rec[105..109].copy_from_slice(&crc.to_le_bytes());
        self.pending_dag_buf.extend_from_slice(&rec);
        if self.remote_store.is_some() {
            self.pending_remote_dags.push((node.node_hash, rec));
        }
        self.stats.total_physical_bytes += 109;
        Ok(())
    }
}

impl Drop for MerkleDagStore {
    fn drop(&mut self) {
        let _ = self.flush_batch(false);
    }
}

fn pack_path(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("pack_{id:06}.pak"))
}

fn pack_idx_path(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("pack_{id:06}.idx"))
}

/// Spill hot startup maps to `DiskHashIndex`es and clear them to keep startup RAM strictly bounded.
fn spill_maps_to_disk(
    chunks: &mut HashMap<Hash256, ChunkLocation>,
    nodes: &mut HashMap<Hash256, DagNode>,
    chunk_disk_idx: &DiskHashIndex<CHUNK_LOC_VSIZE>,
    node_disk_idx: &DiskHashIndex<DAG_NODE_VSIZE>,
    max_ram: usize,
) -> Result<()> {
    if !chunks.is_empty() {
        let batch: Vec<([u8; 32], [u8; CHUNK_LOC_VSIZE])> = chunks
            .iter()
            .map(|(h, loc)| (h.0, loc.encode_fixed()))
            .collect();
        chunk_disk_idx.insert_batch(&batch)?;
        chunks.clear();
        chunks.shrink_to(max_ram.min(4_096));
    }
    if !nodes.is_empty() {
        let batch: Vec<([u8; 32], [u8; DAG_NODE_VSIZE])> = nodes
            .iter()
            .map(|(h, node)| (h.0, node.encode_fixed()))
            .collect();
        node_disk_idx.insert_batch(&batch)?;
        nodes.clear();
        nodes.shrink_to(max_ram.min(4_096));
    }
    Ok(())
}

/// Write a compact sorted `.idx` sidecar (`48B/entry + CRC32C`) directly from a sealed packfile
/// header scan (seeks over compressed payloads — accurate even when chunks spilled out of RAM!).
fn write_pack_idx_from_packfile(dir: &Path, pack_id: u32) -> Result<()> {
    let p = pack_path(dir, pack_id);
    let mut f = File::open(&p)?;
    let file_len = f.metadata()?.len();
    let mut entries: Vec<(Hash256, ChunkLocation)> = Vec::new();
    let mut pos = 0u64;
    let mut hdr = [0u8; 44];
    while pos + 44 <= file_len {
        f.seek(SeekFrom::Start(pos))?;
        f.read_exact(&mut hdr)?;
        let mut h = [0u8; 32];
        h.copy_from_slice(&hdr[0..32]);
        let raw_len = u32::from_le_bytes(hdr[32..36].try_into().unwrap());
        let comp_len = u32::from_le_bytes(hdr[36..40].try_into().unwrap());
        let Some(end) = pos.checked_add(44).and_then(|v| v.checked_add(comp_len as u64)) else {
            break;
        };
        if end > file_len {
            break;
        }
        entries.push((
            Hash256(h),
            ChunkLocation {
                pack_id,
                offset: pos,
                compressed_len: comp_len,
                raw_len,
            },
        ));
        pos = end;
    }
    entries.sort_by_key(|(h, _)| h.0);
    let mut buf = Vec::with_capacity(12 + entries.len() * 48);
    buf.extend_from_slice(b"TIDX");
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (h, loc) in entries {
        buf.extend_from_slice(&h.0);
        buf.extend_from_slice(&loc.offset.to_le_bytes());
        buf.extend_from_slice(&loc.raw_len.to_le_bytes());
        buf.extend_from_slice(&loc.compressed_len.to_le_bytes());
    }
    let crc = crc32c(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    let tmp = dir.join(format!("pack_{pack_id:06}.idx.tmp"));
    let dst = pack_idx_path(dir, pack_id);
    {
        let mut out = File::create(&tmp)?;
        out.write_all(&buf)?;
        out.sync_data()?;
    }
    fs::rename(&tmp, &dst)?;
    if let Ok(df) = File::open(dir) {
        df.sync_all()?;
    }
    Ok(())
}

fn try_load_pack_idx(
    dir: &Path,
    pack_id: u32,
    chunks: &mut HashMap<Hash256, ChunkLocation>,
    chunk_disk_idx: &DiskHashIndex<CHUNK_LOC_VSIZE>,
    max_ram: usize,
    stats: &mut MerkleDagStats,
) -> Result<bool> {
    let p = pack_idx_path(dir, pack_id);
    let Ok(data) = fs::read(&p) else {
        return Ok(false);
    };
    if data.len() < 12 || &data[0..4] != b"TIDX" {
        return Ok(false);
    }
    let stored_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
    if crc32c(&data[..data.len() - 4]) != stored_crc {
        return Ok(false);
    }
    let count = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    let Some(expected_len) = count
        .checked_mul(48)
        .and_then(|v| v.checked_add(12))
    else {
        return Ok(false);
    };
    if expected_len != data.len() {
        return Ok(false);
    }
    for i in 0..count {
        let base = 8 + i * 48;
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[base..base + 32]);
        let offset = u64::from_le_bytes(data[base + 32..base + 40].try_into().unwrap());
        let raw_len = u32::from_le_bytes(data[base + 40..base + 44].try_into().unwrap());
        let compressed_len = u32::from_le_bytes(data[base + 44..base + 48].try_into().unwrap());
        if !chunk_disk_idx.contains(&h)? {
            chunks.insert(
                Hash256(h),
                ChunkLocation {
                    pack_id,
                    offset,
                    compressed_len,
                    raw_len,
                },
            );
            if chunks.len() > max_ram {
                let batch: Vec<([u8; 32], [u8; CHUNK_LOC_VSIZE])> = chunks
                    .iter()
                    .map(|(k, loc)| (k.0, loc.encode_fixed()))
                    .collect();
                chunk_disk_idx.insert_batch(&batch)?;
                chunks.clear();
                chunks.shrink_to(max_ram.min(4_096));
            }
        }
        stats.total_physical_bytes += (44 + compressed_len) as u64;
        stats.total_logical_bytes += raw_len as u64;
    }
    Ok(true)
}

fn list_pack_ids(dir: &Path) -> Result<Vec<u32>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().to_string();
        if let Some(rest) = name.strip_prefix("pack_").and_then(|s| s.strip_suffix(".pak"))
            && let Ok(id) = rest.parse::<u32>() {
                ids.push(id);
            }
    }
    Ok(ids)
}

fn remote_pack_key(prefix: &str, pack_id: u32) -> String {
    format!("{prefix}/merkle/packs/pack_{pack_id:08}.tpak")
}

fn remote_pack_tidx_key(prefix: &str, pack_id: u32) -> String {
    format!("{prefix}/merkle/packs/pack_{pack_id:08}.tidx")
}

fn parse_remote_pack_id_from_key(key: &str, suffix: &str) -> Option<u32> {
    let fname = key.rsplit('/').next()?;
    let inner = fname.strip_prefix("pack_")?.strip_suffix(suffix)?;
    inner.parse::<u32>().ok()
}

fn encode_remote_pack_tidx(
    pack_id: u32,
    chunks: &[(Hash256, RemoteChunkLoc)],
    dags: &[(Hash256, RemoteDagLoc)],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(24 + chunks.len() * 48 + dags.len() * 40);
    buf.extend_from_slice(REMOTE_TIDX_MAGIC);
    buf.extend_from_slice(&REMOTE_TIDX_VERSION.to_le_bytes());
    buf.extend_from_slice(&pack_id.to_le_bytes());
    buf.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(dags.len() as u32).to_le_bytes());
    for (h, loc) in chunks {
        buf.extend_from_slice(&h.0);
        buf.extend_from_slice(&loc.offset.to_le_bytes());
        buf.extend_from_slice(&loc.raw_len.to_le_bytes());
        buf.extend_from_slice(&loc.comp_len.to_le_bytes());
    }
    for (h, loc) in dags {
        buf.extend_from_slice(&h.0);
        buf.extend_from_slice(&loc.offset.to_le_bytes());
    }
    let crc = crc32c(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    buf
}

fn decode_remote_pack_tidx(data: &[u8]) -> Result<DecodedRemotePack> {
    if data.len() < 24 || &data[0..4] != REMOTE_TIDX_MAGIC {
        return Err(DbError::Corruption("invalid remote Merkle .tidx magic".into()));
    }
    let ver = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if ver != REMOTE_TIDX_VERSION {
        return Err(DbError::Corruption(format!(
            "unsupported remote Merkle .tidx version {ver}"
        )));
    }
    let stored_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
    if crc32c(&data[..data.len() - 4]) != stored_crc {
        return Err(DbError::Corruption(
            "remote Merkle .tidx CRC32C mismatch".into(),
        ));
    }
    let pack_id = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let chunk_count = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    let dag_count = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
    let expected_len = 24usize
        .checked_add(
            chunk_count
                .checked_mul(48)
                .ok_or_else(|| DbError::Corruption("remote Merkle .tidx chunk overflow".into()))?,
        )
        .and_then(|v| {
            dag_count
                .checked_mul(40)
                .and_then(|d| v.checked_add(d))
        })
        .ok_or_else(|| DbError::Corruption("remote Merkle .tidx length overflow".into()))?;
    if expected_len != data.len() {
        return Err(DbError::Corruption(format!(
            "remote Merkle .tidx length {} != expected {expected_len}",
            data.len()
        )));
    }
    let mut pos = 20usize;
    let mut chunks = Vec::with_capacity(chunk_count);
    for _ in 0..chunk_count {
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[pos..pos + 32]);
        let offset = u64::from_le_bytes(data[pos + 32..pos + 40].try_into().unwrap());
        let raw_len = u32::from_le_bytes(data[pos + 40..pos + 44].try_into().unwrap());
        let comp_len = u32::from_le_bytes(data[pos + 44..pos + 48].try_into().unwrap());
        pos += 48;
        chunks.push((
            Hash256(h),
            RemoteChunkLoc {
                pack_id,
                offset,
                raw_len,
                comp_len,
            },
        ));
    }
    let mut dags = Vec::with_capacity(dag_count);
    for _ in 0..dag_count {
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[pos..pos + 32]);
        let offset = u64::from_le_bytes(data[pos + 32..pos + 40].try_into().unwrap());
        pos += 40;
        dags.push((Hash256(h), RemoteDagLoc { pack_id, offset }));
    }
    Ok((pack_id, chunks, dags))
}

fn refresh_remote_pack_dir(
    dir_lock: &RwLock<RemotePackDirectory>,
    store: &dyn ObjectStore,
    prefix: &str,
) -> Result<usize> {
    let list_pref = format!("{prefix}/merkle/packs/");
    let keys = store.list(&list_pref)?;
    let already_loaded: HashSet<u32> = dir_lock
        .read()
        .map_err(|e| DbError::LockPoisoned(e.to_string()))?
        .loaded_pack_ids
        .clone();

    let mut to_fetch: Vec<(u32, String)> = Vec::new();
    for key in keys {
        if let Some(pid) = parse_remote_pack_id_from_key(&key, ".tidx")
            && !already_loaded.contains(&pid)
        {
            to_fetch.push((pid, key));
        }
    }
    if to_fetch.is_empty() {
        return Ok(0);
    }
    to_fetch.sort_unstable_by_key(|(pid, _)| *pid);

    let mut parsed = Vec::with_capacity(to_fetch.len());
    for (_, key) in to_fetch {
        let raw = store.get(&key)?;
        parsed.push(decode_remote_pack_tidx(&raw)?);
    }

    let loaded_count = parsed.len();
    let mut g = dir_lock
        .write()
        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
    for (pid, chunks, dags) in parsed {
        if g.loaded_pack_ids.insert(pid) {
            for (h, loc) in chunks {
                g.chunks.insert(h, loc);
            }
            for (h, loc) in dags {
                g.nodes.insert(h, loc);
            }
        }
    }
    Ok(loaded_count)
}

fn read_raw_chunks_from_pack(
    dir: &Path,
    pack_id: u32,
    start_offset: u64,
    out: &mut Vec<(Hash256, Vec<u8>)>,
) -> Result<()> {
    let path = pack_path(dir, pack_id);
    if !path.exists() {
        return Ok(());
    }
    let mut f = File::open(&path)?;
    let file_len = f.metadata()?.len();
    if start_offset >= file_len {
        return Ok(());
    }
    f.seek(SeekFrom::Start(start_offset))?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    let mut pos = 0usize;
    while pos + 44 <= data.len() {
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[pos..pos + 32]);
        let comp_len = u32::from_le_bytes(data[pos + 36..pos + 40].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(data[pos + 40..pos + 44].try_into().unwrap());
        let Some(end) = pos.checked_add(44).and_then(|v| v.checked_add(comp_len)) else {
            break;
        };
        if end > data.len() || crc32c(&data[pos + 44..end]) != expected_crc {
            break;
        }
        out.push((Hash256(h), data[pos..end].to_vec()));
        pos = end;
    }
    Ok(())
}

fn read_raw_dags_from_log(
    path: &Path,
    start_offset: u64,
    out: &mut Vec<(Hash256, [u8; 109])>,
) -> Result<()> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if start_offset >= file_len {
        return Ok(());
    }
    f.seek(SeekFrom::Start(start_offset))?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    let mut pos = 0usize;
    while pos + 109 <= data.len() {
        let rec_slice = &data[pos..pos + 109];
        let expected = u32::from_le_bytes(rec_slice[105..109].try_into().unwrap());
        if crc32c(&rec_slice[0..105]) != expected {
            break;
        }
        let mut nh = [0u8; 32];
        nh.copy_from_slice(&rec_slice[0..32]);
        let mut rec = [0u8; 109];
        rec.copy_from_slice(rec_slice);
        out.push((Hash256(nh), rec));
        pos += 109;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct MerkleIndexCheckpoint {
    indexed_pack_id: u32,
    indexed_pack_offset: u64,
    indexed_dag_offset: u64,
    total_physical_bytes: u64,
    total_logical_bytes: u64,
}

fn checkpoint_meta_path(dir: &Path) -> PathBuf {
    dir.join("merkle_idx").join("checkpoint.meta")
}

fn write_checkpoint_meta(dir: &Path, cp: &MerkleIndexCheckpoint) -> Result<()> {
    let idx_dir = dir.join("merkle_idx");
    fs::create_dir_all(&idx_dir)?;
    let mut buf = [0u8; CHECKPOINT_META_LEN];
    buf[0..4].copy_from_slice(CHECKPOINT_META_MAGIC);
    buf[4..8].copy_from_slice(&CHECKPOINT_META_VERSION.to_le_bytes());
    buf[8..12].copy_from_slice(&cp.indexed_pack_id.to_le_bytes());
    buf[12..20].copy_from_slice(&cp.indexed_pack_offset.to_le_bytes());
    buf[20..28].copy_from_slice(&cp.indexed_dag_offset.to_le_bytes());
    buf[28..36].copy_from_slice(&cp.total_physical_bytes.to_le_bytes());
    buf[36..44].copy_from_slice(&cp.total_logical_bytes.to_le_bytes());
    let crc = crc32c(&buf[0..44]);
    buf[44..48].copy_from_slice(&crc.to_le_bytes());

    let tmp_path = idx_dir.join("checkpoint.meta.tmp");
    let final_path = checkpoint_meta_path(dir);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&buf)?;
        f.sync_data()?;
    }
    fs::rename(&tmp_path, &final_path)?;
    let _ = File::open(&idx_dir).and_then(|d| d.sync_all());
    Ok(())
}

fn read_checkpoint_meta(dir: &Path) -> Option<MerkleIndexCheckpoint> {
    let data = fs::read(checkpoint_meta_path(dir)).ok()?;
    if data.len() != CHECKPOINT_META_LEN || &data[0..4] != CHECKPOINT_META_MAGIC {
        return None;
    }
    let ver = u32::from_le_bytes(data[4..8].try_into().ok()?);
    if ver != CHECKPOINT_META_VERSION {
        return None;
    }
    let stored_crc = u32::from_le_bytes(data[44..48].try_into().ok()?);
    if crc32c(&data[0..44]) != stored_crc {
        return None;
    }
    Some(MerkleIndexCheckpoint {
        indexed_pack_id: u32::from_le_bytes(data[8..12].try_into().ok()?),
        indexed_pack_offset: u64::from_le_bytes(data[12..20].try_into().ok()?),
        indexed_dag_offset: u64::from_le_bytes(data[20..28].try_into().ok()?),
        total_physical_bytes: u64::from_le_bytes(data[28..36].try_into().ok()?),
        total_logical_bytes: u64::from_le_bytes(data[36..44].try_into().ok()?),
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_packfile_from_offset(
    dir: &Path,
    pack_id: u32,
    is_active: bool,
    start_offset: u64,
    chunks: &mut HashMap<Hash256, ChunkLocation>,
    chunk_disk_idx: &DiskHashIndex<CHUNK_LOC_VSIZE>,
    max_ram: usize,
    stats: &mut MerkleDagStats,
) -> Result<u64> {
    // Fast O(entries) sidecar `.idx` path for sealed historical packs when starting from offset 0.
    if start_offset == 0
        && !is_active
        && try_load_pack_idx(dir, pack_id, chunks, chunk_disk_idx, max_ram, stats)?
    {
        let idx_len = fs::metadata(pack_idx_path(dir, pack_id))
            .map(|m| m.len())
            .unwrap_or(0);
        return Ok(idx_len);
    }
    let path = pack_path(dir, pack_id);
    let mut f = File::open(&path)?;
    let file_len = f.metadata()?.len();
    if start_offset >= file_len {
        return Ok(0);
    }
    f.seek(SeekFrom::Start(start_offset))?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    let replayed = data.len() as u64;
    let mut pos = 0usize;
    let mut valid_end = 0usize;

    while pos + 44 <= data.len() {
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[pos..pos + 32]);
        let raw_len = u32::from_le_bytes(data[pos + 32..pos + 36].try_into().unwrap());
        let comp_len = u32::from_le_bytes(data[pos + 36..pos + 40].try_into().unwrap());
        let expected_crc = u32::from_le_bytes(data[pos + 40..pos + 44].try_into().unwrap());
        let Some(end) = pos
            .checked_add(44)
            .and_then(|v| v.checked_add(comp_len as usize))
        else {
            break;
        };
        if end > data.len() {
            break;
        }
        if crc32c(&data[pos + 44..end]) != expected_crc {
            break;
        }
        if !chunk_disk_idx.contains(&h)? {
            chunks.insert(
                Hash256(h),
                ChunkLocation {
                    pack_id,
                    offset: start_offset.saturating_add(pos as u64),
                    compressed_len: comp_len,
                    raw_len,
                },
            );
            if chunks.len() > max_ram {
                let batch: Vec<([u8; 32], [u8; CHUNK_LOC_VSIZE])> = chunks
                    .iter()
                    .map(|(k, loc)| (k.0, loc.encode_fixed()))
                    .collect();
                chunk_disk_idx.insert_batch(&batch)?;
                chunks.clear();
                chunks.shrink_to(max_ram.min(4_096));
            }
        }
        stats.total_physical_bytes += (44 + comp_len) as u64;
        stats.total_logical_bytes += raw_len as u64;
        pos = end;
        valid_end = pos;
    }

    if valid_end < data.len() {
        let abs_valid_end = start_offset.saturating_add(valid_end as u64);
        if is_active {
            // Safely truncate torn tail chunk on active packfile only
            let f = OpenOptions::new().write(true).open(&path)?;
            f.set_len(abs_valid_end)?;
            f.sync_data()?;
        } else {
            return Err(DbError::Corruption(format!(
                "corrupted historical packfile {:?} at offset {abs_valid_end}",
                path
            )));
        }
    }
    Ok(replayed)
}

fn load_dag_nodes_from_offset(
    path: &Path,
    start_offset: u64,
    nodes: &mut HashMap<Hash256, DagNode>,
    chunks: &mut HashMap<Hash256, ChunkLocation>,
    chunk_disk_idx: &DiskHashIndex<CHUNK_LOC_VSIZE>,
    node_disk_idx: &DiskHashIndex<DAG_NODE_VSIZE>,
    max_ram: usize,
) -> Result<(u64, u64)> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if start_offset >= file_len {
        return Ok((0, 0));
    }
    f.seek(SeekFrom::Start(start_offset))?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    let replayed = data.len() as u64;
    let mut pos = 0usize;
    let mut valid_end = 0usize;
    let mut record_count = 0u64;
    while pos + 109 <= data.len() {
        let rec = &data[pos..pos + 109];
        let expected = u32::from_le_bytes(rec[105..109].try_into().unwrap());
        if crc32c(&rec[0..105]) != expected {
            break;
        }
        let mut nh = [0u8; 32];
        nh.copy_from_slice(&rec[0..32]);
        let parent_hash = if rec[32] != 0 {
            let mut ph = [0u8; 32];
            ph.copy_from_slice(&rec[33..65]);
            Some(Hash256(ph))
        } else {
            None
        };
        let mut ch = [0u8; 32];
        ch.copy_from_slice(&rec[65..97]);
        let depth = u32::from_le_bytes(rec[97..101].try_into().unwrap());
        let approx_tokens = u32::from_le_bytes(rec[101..105].try_into().unwrap());
        if !node_disk_idx.contains(&nh)? {
            nodes.insert(
                Hash256(nh),
                DagNode {
                    node_hash: Hash256(nh),
                    parent_hash,
                    chunk_hash: Hash256(ch),
                    depth,
                    approx_tokens,
                },
            );
            if chunks.len().saturating_add(nodes.len()) > max_ram {
                spill_maps_to_disk(chunks, nodes, chunk_disk_idx, node_disk_idx, max_ram)?;
            }
        }
        record_count += 1;
        pos += 109;
        valid_end = pos;
    }
    if valid_end < data.len() {
        let abs_valid_end = start_offset.saturating_add(valid_end as u64);
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(abs_valid_end)?;
        f.sync_data()?;
    }
    Ok((record_count, replayed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_dag_prefix_dedup_and_cache_analysis() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_merkle_test_{}",
            SpanId::new_random().to_hex()
        ));
        let mut store = MerkleDagStore::open(&dir).unwrap();

        let sys_prompt = ChatMessage::new(
            "system",
            "You are an autonomous Rust engineering agent. ".repeat(80),
        );
        let mut history = vec![sys_prompt.clone()];
        let mut turns = Vec::new();

        for step in 0..25u32 {
            history.push(ChatMessage::new("user", format!("Step {step} observation: {}", "data ".repeat(30))));
            let (head, depth) = store.intern_messages(&history).unwrap();
            assert_eq!(depth, history.len() as u32);
            turns.push((SpanId::new_random(), step, head.unwrap()));
            history.push(ChatMessage::new("assistant", format!("Thought {step}: calling bash tool")));
        }

        // Verify massive O(N^2) -> O(N) compression!
        assert!(
            store.stats.dedup_savings_ratio() > 10.0,
            "expected >10x savings on 25-turn agent, got {:.2}x",
            store.stats.dedup_savings_ratio()
        );

        // Verify lossless reconstruction
        let last_head = turns.last().unwrap().2;
        let reconstructed = store.reconstruct_messages(last_head).unwrap();
        assert_eq!(reconstructed.len(), 50); // 1 sys + 25 user + 24 assistant
        assert_eq!(reconstructed[0].role, "system");

        // Now simulate a prompt-cache bust by mutating system prompt on turn 25
        let mut busted = history.clone();
        busted[0] = ChatMessage::new("system", "MUTATED SYSTEM PROMPT");
        let (bust_head, _) = store.intern_messages(&busted).unwrap();
        turns.push((SpanId::new_random(), 25, bust_head.unwrap()));

        let report = store.analyze_prefix_reuse(&turns).unwrap();
        assert_eq!(report.cache_bust_count, 1);
        assert!(report.steps.last().unwrap().cache_busted);
        assert!(report.steps.last().unwrap().bust_reason.as_ref().unwrap().contains("message[0]"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merkle_legacy_lz4_compat_and_image_delta_depth_cap() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_merkle_compat_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Hand-craft a legacy raw-LZ4 chunk entry inside pack_000001.pak
        let legacy_raw = b"legacy pre-TC01 merkle chunk payload repeated repeated repeated".repeat(16);
        let mut h = Blake3Hasher::new();
        h.update(&[0x00]);
        h.update(&legacy_raw);
        let legacy_hash = Hash256(h.finalize());
        let legacy_comp = lz4::compress(&legacy_raw);
        let mut entry = Vec::with_capacity(44 + legacy_comp.len());
        entry.extend_from_slice(&legacy_hash.0);
        entry.extend_from_slice(&(legacy_raw.len() as u32).to_le_bytes());
        entry.extend_from_slice(&(legacy_comp.len() as u32).to_le_bytes());
        entry.extend_from_slice(&crc32c(&legacy_comp).to_le_bytes());
        entry.extend_from_slice(&legacy_comp);
        fs::write(pack_path(&dir, 1), &entry).unwrap();

        // 2. Open MerkleDagStore, read legacy LZ4 chunk AND write new TC01 chunk + 34-frame image chain
        let mut store = MerkleDagStore::open(&dir).unwrap();
        assert_eq!(store.read_blob(legacy_hash).unwrap(), legacy_raw);

        let new_raw = b"new TC01 adaptive chunk payload repeated repeated repeated".repeat(16);
        let new_hash = store.intern_blob(&new_raw).unwrap();
        assert_eq!(store.read_blob(new_hash).unwrap(), new_raw);

        // 3. 34-frame image chain: frame 0 = TI01, frames 1..=32 = FD01, frame 33 = forced TI01 keyframe!
        // Use a textured 64x64 background so TI01 keyframe is ~12 KiB while 1-pixel FD01 delta is <120 B.
        let mut s: u64 = 0x1234_5678_9ABC_DEF0;
        let mut px: Vec<u8> = (0..64 * 64 * 4)
            .map(|_| {
                s = s
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (s >> 56) as u8
            })
            .collect();
        let mut prev_hash = None;
        let mut infos = Vec::new();
        for step in 0..34usize {
            // Mutate 1 unique pixel per frame so hashes differ and deltas stay tiny
            let idx = (step * 4) % px.len();
            px[idx] = px[idx].wrapping_add(13);
            let info = store
                .put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &px, prev_hash.as_ref())
                .unwrap();
            prev_hash = Some(info.media_hash);
            infos.push((info, px.clone()));
        }
        assert!(!infos[0].0.is_delta, "frame 0 must be keyframe");
        assert!(infos[1].0.is_delta, "frame 1 should be delta");
        assert!(infos[32].0.is_delta, "frame 32 (depth 32) should still be delta");
        assert!(!infos[33].0.is_delta, "frame 33 must reset to TI01 keyframe (depth cap 32)");

        let last_dec = store
            .get_raw_image_lossless(&infos[33].0.media_hash, 64 * 64)
            .unwrap()
            .unwrap();
        assert_eq!(last_dec.pixels, infos[33].1);
        let d32_dec = store
            .get_raw_image_lossless(&infos[32].0.media_hash, 64 * 64)
            .unwrap()
            .unwrap();
        assert_eq!(d32_dec.pixels, infos[32].1);

        let _ = fs::remove_dir_all(&dir);
    }
}
