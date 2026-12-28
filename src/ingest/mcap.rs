//! **Native Pure-Rust ROS 2 / Foxglove `MCAP` v0 Binary Reader, Writer & Multi-Sensor Hardware-Clock `ASOF` Synchronizer.**
//!
//! - Implements the official **MCAP v0 binary specification** (`\x89MCAP0\r\n` magic, `Header 0x01`,
//!   `Footer 0x02`, `Schema 0x03`, `Channel 0x04`, `Message 0x05`, `Chunk 0x06` with `""`/`"none"`,
//!   standard LZ4 Frame `"lz4"`, and `"zstd"` compression, `DataEnd 0x0F`, and Summary `Statistics 0x0B`).
//! - Exact **IEEE 802.3 CRC-32** verification on chunks, data section, and summary footer.
//! - Bounded DoS-safe streaming reader (`MAX_MCAP_RECORD_BYTES = 128 MiB`,
//!   `MAX_MCAP_CHUNK_UNCOMPRESSED = 256 MiB`, zero panics on malformed/truncated/zip-bomb files).
//! - **Multi-Sensor Hardware-Clock `ASOF` Synchronizer (`sync_multi_sensor_episode`)**:
//!   linear-time `O(N_master + N_messages)` nanosecond `Backward` (strictly causal) or `Nearest`
//!   alignment across heterogeneous sensor rates (e.g., 8× cameras @ 36 FPS, LiDAR @ 10 Hz,
//!   CAN bus @ 100 Hz, IMU @ 1 kHz, planner @ 20 Hz) with global & per-topic `max_skew_ns`.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use crate::codec::compress::zstd_decompress_bounded;
use crate::codec::json::JsonValue;
use crate::codec::lz4 as tdb_lz4;
use crate::error::{DbError, Result};
use crate::model::ids::TraceId;
use crate::robotics::SensorFrame;

/// Official MCAP v0 8-byte file magic (appears at both start and end of every MCAP file).
pub const MCAP_MAGIC: &[u8; 8] = b"\x89MCAP0\r\n";

/// Maximum single MCAP record byte length accepted by the reader (`128 MiB`).
pub const MAX_MCAP_RECORD_BYTES: usize = 128 * 1024 * 1024;
/// Maximum uncompressed chunk size accepted by the reader (`256 MiB`, zip-bomb guard).
pub const MAX_MCAP_CHUNK_UNCOMPRESSED: usize = 256 * 1024 * 1024;
/// Maximum cumulative uncompressed chunk bytes across an entire MCAP file (`256 MiB`, multi-chunk zip-bomb guard).
pub const MAX_MCAP_TOTAL_UNCOMPRESSED: usize = 256 * 1024 * 1024;
/// Maximum total records read in a single MCAP file (guards against degenerate 0-byte record floods).
pub const MAX_MCAP_RECORDS: usize = 2_000_000;

/// Official MCAP v0 record opcodes.
pub const OP_HEADER: u8 = 0x01;
pub const OP_FOOTER: u8 = 0x02;
pub const OP_SCHEMA: u8 = 0x03;
pub const OP_CHANNEL: u8 = 0x04;
pub const OP_MESSAGE: u8 = 0x05;
pub const OP_CHUNK: u8 = 0x06;
pub const OP_MESSAGE_INDEX: u8 = 0x07;
pub const OP_CHUNK_INDEX: u8 = 0x08;
pub const OP_ATTACHMENT: u8 = 0x09;
pub const OP_ATTACHMENT_INDEX: u8 = 0x0A;
pub const OP_STATISTICS: u8 = 0x0B;
pub const OP_METADATA: u8 = 0x0C;
pub const OP_METADATA_INDEX: u8 = 0x0D;
pub const OP_SUMMARY_OFFSET: u8 = 0x0E;
pub const OP_DATA_END: u8 = 0x0F;

/// MCAP Chunk compression mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum McapCompression {
    /// Uncompressed chunk (`""`).
    None,
    /// Standard LZ4 Frame compression (`"lz4"`).
    Lz4,
    /// Standard Zstandard compression (`"zstd"`).
    #[default]
    Zstd,
}

impl McapCompression {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "" | "none" => Ok(Self::None),
            "lz4" => Ok(Self::Lz4),
            "zstd" => Ok(Self::Zstd),
            other => Err(DbError::Codec(format!(
                "MCAP unsupported chunk compression '{other}'"
            ))),
        }
    }
}

/// MCAP `Header` record (`0x01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McapHeader {
    pub profile: String,
    pub library: String,
}

impl Default for McapHeader {
    fn default() -> Self {
        Self {
            profile: "ros2".into(),
            library: "trajectdb-mcap-v1.9.0".into(),
        }
    }
}

/// MCAP `Footer` record (`0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct McapFooter {
    pub summary_start: u64,
    pub summary_offset_start: u64,
    pub summary_crc: u32,
}

/// MCAP `Schema` record (`0x03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McapSchema {
    pub id: u16,
    pub name: String,
    pub encoding: String,
    pub data: Vec<u8>,
}

/// MCAP `Channel` record (`0x04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McapChannel {
    pub id: u16,
    pub schema_id: u16,
    pub topic: String,
    pub message_encoding: String,
    pub metadata: BTreeMap<String, String>,
}

/// MCAP `Message` record (`0x05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McapMessage {
    pub channel_id: u16,
    pub sequence: u32,
    /// Recording timestamp in nanoseconds since epoch.
    pub log_time: u64,
    /// Hardware sensor publish/capture timestamp in nanoseconds since epoch.
    pub publish_time: u64,
    pub data: Vec<u8>,
}

/// MCAP Summary `Statistics` record (`0x0B`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct McapStatistics {
    pub message_count: u64,
    pub schema_count: u16,
    pub channel_count: u32,
    pub attachment_count: u32,
    pub metadata_count: u32,
    pub chunk_count: u32,
    pub message_start_time: u64,
    pub message_end_time: u64,
    pub channel_message_counts: BTreeMap<u16, u64>,
}

/// Full parsed MCAP v0 episode container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McapEpisode {
    pub header: McapHeader,
    pub footer: McapFooter,
    pub schemas: BTreeMap<u16, McapSchema>,
    pub channels: BTreeMap<u16, McapChannel>,
    pub messages: Vec<McapMessage>,
    pub statistics: Option<McapStatistics>,
    pub chunks_read: u32,
}

impl McapEpisode {
    /// Lookup channel topic name by `channel_id`.
    pub fn topic_for_channel(&self, channel_id: u16) -> Option<&str> {
        self.channels.get(&channel_id).map(|c| c.topic.as_str())
    }
}

/// Options controlling [`McapWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McapWriteOptions {
    pub compression: McapCompression,
    /// When `true`, records are buffered into `Chunk (0x06)` records; when `false`, records are
    /// written unchunked directly into the data section.
    pub use_chunks: bool,
    /// Target uncompressed chunk size before flushing a chunk (default `1 MiB`).
    pub chunk_target_bytes: usize,
}

impl Default for McapWriteOptions {
    fn default() -> Self {
        Self {
            compression: McapCompression::Zstd,
            use_chunks: true,
            chunk_target_bytes: 1024 * 1024,
        }
    }
}

// ============================================================================
// 1. Standard IEEE 802.3 CRC-32 (`0xEDB88320`) & xxHash32 (for LZ4 Frame)
// ============================================================================

static CRC32_IEEE_TABLES: OnceLock<[[u32; 256]; 4]> = OnceLock::new();

fn crc32_ieee_tables() -> &'static [[u32; 256]; 4] {
    CRC32_IEEE_TABLES.get_or_init(|| {
        const POLY: u32 = 0xEDB8_8320;
        let mut t = [[0u32; 256]; 4];
        for i in 0..256u32 {
            let mut c = i;
            for _ in 0..8 {
                if (c & 1) != 0 {
                    c = (c >> 1) ^ POLY;
                } else {
                    c >>= 1;
                }
            }
            t[0][i as usize] = c;
        }
        for i in 0..256 {
            let mut c = t[0][i];
            for k in 1..4 {
                c = (c >> 8) ^ t[0][(c & 0xFF) as usize];
                t[k][i] = c;
            }
        }
        t
    })
}

/// Compute official IEEE 802.3 CRC-32 (MCAP v0 standard checksum).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_append(0, data)
}

/// Incrementally extend an IEEE 802.3 CRC-32 checksum.
pub fn crc32_ieee_append(initial: u32, data: &[u8]) -> u32 {
    let t = crc32_ieee_tables();
    let mut crc = !initial;
    let mut i = 0usize;
    let len = data.len();
    while i + 4 <= len {
        let w = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        crc ^= w;
        crc = t[3][(crc & 0xFF) as usize]
            ^ t[2][((crc >> 8) & 0xFF) as usize]
            ^ t[1][((crc >> 16) & 0xFF) as usize]
            ^ t[0][((crc >> 24) & 0xFF) as usize];
        i += 4;
    }
    while i < len {
        crc = (crc >> 8) ^ t[0][((crc ^ (data[i] as u32)) & 0xFF) as usize];
        i += 1;
    }
    !crc
}

/// Pure-Rust xxHash32 (used by the official LZ4 Frame v1.6.4 header & content checksums).
fn xxh32(data: &[u8], seed: u32) -> u32 {
    const P1: u32 = 2_654_435_761;
    const P2: u32 = 2_246_822_519;
    const P3: u32 = 3_266_489_917;
    const P4: u32 = 668_265_263;
    const P5: u32 = 374_761_393;

    let len = data.len();
    let mut i = 0usize;
    let mut h: u32;

    if len >= 16 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while i + 16 <= len {
            let k1 = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            let k2 = u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]);
            let k3 = u32::from_le_bytes([data[i + 8], data[i + 9], data[i + 10], data[i + 11]]);
            let k4 = u32::from_le_bytes([data[i + 12], data[i + 13], data[i + 14], data[i + 15]]);
            v1 = v1.wrapping_add(k1.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v2 = v2.wrapping_add(k2.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v3 = v3.wrapping_add(k3.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v4 = v4.wrapping_add(k4.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            i += 16;
        }
        h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
    } else {
        h = seed.wrapping_add(P5);
    }

    h = h.wrapping_add(len as u32);
    while i + 4 <= len {
        let k = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        h = h.wrapping_add(k.wrapping_mul(P3)).rotate_left(17).wrapping_mul(P4);
        i += 4;
    }
    while i < len {
        h = h
            .wrapping_add((data[i] as u32).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        i += 1;
    }

    h ^= h >> 15;
    h = h.wrapping_mul(P2);
    h ^= h >> 13;
    h = h.wrapping_mul(P3);
    h ^= h >> 16;
    h
}

// ============================================================================
// 2. Official LZ4 Frame v1.6.4 Encoder/Decoder (for MCAP `"lz4"` Chunks)
// ============================================================================

const LZ4_FRAME_MAGIC: [u8; 4] = [0x04, 0x22, 0x4D, 0x18];
const LZ4_MAX_BLOCK_BYTES: usize = 4 * 1024 * 1024;

/// Encode bytes into a standard LZ4 Frame (`0x184D2204`, 4 MiB independent blocks + Content Size).
fn lz4_frame_compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2 + 32);
    out.extend_from_slice(&LZ4_FRAME_MAGIC);
    // Descriptor: FLG = 0x68 (version=01, B.Indep=1, C.Size=1), BD = 0x70 (4 MiB max block)
    let mut desc = [0u8; 10];
    desc[0] = 0x68;
    desc[1] = 0x70;
    desc[2..10].copy_from_slice(&(input.len() as u64).to_le_bytes());
    let hc = ((xxh32(&desc, 0) >> 8) & 0xFF) as u8;
    out.extend_from_slice(&desc);
    out.push(hc);

    for block in input.chunks(LZ4_MAX_BLOCK_BYTES) {
        let framed = tdb_lz4::compress(block);
        if framed.len() >= 5 && framed[0] == 1 {
            let raw_lz4 = &framed[5..];
            out.extend_from_slice(&(raw_lz4.len() as u32).to_le_bytes());
            out.extend_from_slice(raw_lz4);
        } else {
            // Uncompressed block flag (MSB = 1)
            let hdr = (block.len() as u32) | 0x8000_0000;
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(block);
        }
    }
    // EndMark
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

/// Bounds-checked pure-Rust standard LZ4 raw block decompressor supporting both
/// independent (`B.Indep=1`) and linked/dependent (`B.Indep=0`) LZ4 Frame blocks.
fn lz4_raw_block_decompress_bounded(
    src: &[u8],
    out: &mut Vec<u8>,
    max_total: usize,
    independent_blocks: bool,
) -> Result<()> {
    let block_start = out.len();
    let mut ip = 0usize;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if ip >= src.len() {
                    return Err(DbError::Codec("LZ4 frame truncated literal length".into()));
                }
                let b = src[ip] as usize;
                ip += 1;
                lit_len = lit_len
                    .checked_add(b)
                    .ok_or_else(|| DbError::Codec("LZ4 frame literal length overflow".into()))?;
                if b != 255 {
                    break;
                }
            }
        }

        let lit_end = ip
            .checked_add(lit_len)
            .ok_or_else(|| DbError::Codec("LZ4 frame literal offset overflow".into()))?;
        if lit_end > src.len() {
            return Err(DbError::Codec("LZ4 frame truncated literals".into()));
        }
        if out.len().checked_add(lit_len).is_none_or(|e| e > max_total) {
            return Err(DbError::Corruption(format!(
                "LZ4 frame output exceeds safety limit {max_total}"
            )));
        }
        out.extend_from_slice(&src[ip..lit_end]);
        ip = lit_end;

        if ip == src.len() {
            break;
        }
        if ip + 2 > src.len() {
            return Err(DbError::Codec("LZ4 frame truncated match offset".into()));
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        let max_lookback = if independent_blocks {
            out.len() - block_start
        } else {
            out.len()
        };
        if offset == 0 || offset > max_lookback {
            return Err(DbError::Codec(format!(
                "LZ4 frame invalid match offset {offset}"
            )));
        }

        let mut match_len = ((token & 0x0F) as usize) + 4;
        if (token & 0x0F) == 15 {
            loop {
                if ip >= src.len() {
                    return Err(DbError::Codec("LZ4 frame truncated match length".into()));
                }
                let b = src[ip] as usize;
                ip += 1;
                match_len = match_len
                    .checked_add(b)
                    .ok_or_else(|| DbError::Codec("LZ4 frame match length overflow".into()))?;
                if b != 255 {
                    break;
                }
            }
        }

        if out
            .len()
            .checked_add(match_len)
            .is_none_or(|e| e > max_total)
        {
            return Err(DbError::Corruption(format!(
                "LZ4 frame match exceeds safety limit {max_total}"
            )));
        }

        let start_src = out.len() - offset;
        if offset >= match_len {
            out.extend_from_within(start_src..start_src + match_len);
        } else if offset == 1 {
            let b = out[start_src];
            out.resize(out.len() + match_len, b);
        } else {
            let mut rem = match_len;
            let mut copy_len = offset;
            while rem > 0 {
                let chunk = rem.min(copy_len);
                out.extend_from_within(start_src..start_src + chunk);
                rem -= chunk;
                copy_len = copy_len.saturating_mul(2);
            }
        }
    }
    Ok(())
}

/// Returns `true` when spec MCAP `DataEnd` (`0x0F`) and linked-block LZ4 (`B.Indep=0`)
/// decoding is enabled on this thread: outside Multi-Raft apply, at or above
/// [`crate::cluster::apply_level::LEVEL_MCAP_SPEC_DECODE`], or inside a Multi-Raft entry
/// stamped by its leader with `mcap_spec_decode`.
fn mcap_spec_decode_enabled() -> bool {
    !crate::cluster::apply_level::replicated_apply_below(
        crate::cluster::apply_level::LEVEL_MCAP_SPEC_DECODE,
    ) || crate::cluster::multi_raft::current_raft_apply_mcap_spec_decode()
}

/// Bounds-checked standard LZ4 Frame (`0x184D2204`) decompressor immune to zip-bombs.
fn lz4_frame_decompress_bounded(src: &[u8], max_uncompressed: usize) -> Result<Vec<u8>> {
    if src.len() < 7 {
        return Err(DbError::Codec("LZ4 frame too short".into()));
    }
    if src[0..4] != LZ4_FRAME_MAGIC {
        return Err(DbError::Codec("invalid LZ4 frame magic".into()));
    }
    let flg = src[4];
    if (flg >> 6) != 0b01 {
        return Err(DbError::Codec("unsupported LZ4 frame version".into()));
    }
    let independent_blocks = (flg & 0x20) != 0;
    if !independent_blocks && !mcap_spec_decode_enabled() {
        return Err(DbError::Codec(
            "LZ4 frame with dependent blocks (B.Indep=0) is unsupported".into(),
        ));
    }
    if (flg & 0x02) != 0 {
        return Err(DbError::Codec("LZ4 frame reserved FLG bit is set".into()));
    }
    let has_block_checksum = (flg & 0x10) != 0;
    let has_content_size = (flg & 0x08) != 0;
    let has_content_checksum = (flg & 0x04) != 0;
    let has_dict_id = (flg & 0x01) != 0;

    let mut pos = 6usize; // past magic + FLG + BD
    let mut declared_content_size: Option<usize> = None;
    if has_content_size {
        if pos + 8 > src.len() {
            return Err(DbError::Codec("LZ4 frame truncated content size".into()));
        }
        let sz = u64::from_le_bytes(src[pos..pos + 8].try_into().unwrap());
        if sz > max_uncompressed as u64 {
            return Err(DbError::Corruption(format!(
                "LZ4 frame declared content size {sz} exceeds safety limit {max_uncompressed}"
            )));
        }
        let sz_usize = usize::try_from(sz)
            .map_err(|_| DbError::Corruption("LZ4 frame declared content size exceeds usize".into()))?;
        declared_content_size = Some(sz_usize);
        pos += 8;
    }
    if has_dict_id {
        if pos + 4 > src.len() {
            return Err(DbError::Codec("LZ4 frame truncated dict id".into()));
        }
        pos += 4;
    }
    if pos >= src.len() {
        return Err(DbError::Codec("LZ4 frame missing header checksum".into()));
    }
    let expected_hc = ((xxh32(&src[4..pos], 0) >> 8) & 0xFF) as u8;
    let actual_hc = src[pos];
    if actual_hc != expected_hc {
        return Err(DbError::Corruption(format!(
            "LZ4 frame header checksum mismatch: expected {expected_hc:#04x}, got {actual_hc:#04x}"
        )));
    }
    pos += 1;

    let init_cap = declared_content_size
        .unwrap_or(src.len().saturating_mul(4))
        .min(max_uncompressed)
        .min(64 * 1024);
    let mut out = Vec::with_capacity(init_cap);

    loop {
        if pos + 4 > src.len() {
            return Err(DbError::Codec("LZ4 frame truncated block header".into()));
        }
        let block_hdr = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
        pos += 4;
        if block_hdr == 0 {
            break; // EndMark
        }
        let uncompressed_flag = (block_hdr & 0x8000_0000) != 0;
        let block_size = (block_hdr & 0x7FFF_FFFF) as usize;
        let block_end = pos
            .checked_add(block_size)
            .ok_or_else(|| DbError::Codec("LZ4 frame block size overflow".into()))?;
        if block_end > src.len() {
            return Err(DbError::Codec("LZ4 frame truncated block data".into()));
        }
        let block_bytes = &src[pos..block_end];
        pos = block_end;

        if has_block_checksum {
            if pos + 4 > src.len() {
                return Err(DbError::Codec("LZ4 frame truncated block checksum".into()));
            }
            let stored = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
            pos += 4;
            if xxh32(block_bytes, 0) != stored {
                return Err(DbError::Corruption("LZ4 frame block checksum mismatch".into()));
            }
        }

        if uncompressed_flag {
            if out
                .len()
                .checked_add(block_size)
                .is_none_or(|e| e > max_uncompressed)
            {
                return Err(DbError::Corruption(format!(
                    "LZ4 uncompressed block exceeds safety limit {max_uncompressed}"
                )));
            }
            out.extend_from_slice(block_bytes);
        } else {
            lz4_raw_block_decompress_bounded(
                block_bytes,
                &mut out,
                max_uncompressed,
                independent_blocks,
            )?;
        }
    }

    if has_content_checksum {
        if pos + 4 > src.len() {
            return Err(DbError::Codec("LZ4 frame truncated content checksum".into()));
        }
        let stored = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
        if xxh32(&out, 0) != stored {
            return Err(DbError::Corruption("LZ4 frame content checksum mismatch".into()));
        }
    }
    if let Some(expected) = declared_content_size
        && out.len() != expected
    {
        return Err(DbError::Corruption(format!(
            "LZ4 frame decoded {} bytes != declared content size {expected}",
            out.len()
        )));
    }
    Ok(out)
}

// ============================================================================
// 3. MCAP v0 Binary Serialization Helpers
// ============================================================================

fn write_mcap_string(s: &str, out: &mut Vec<u8>) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn write_mcap_bytes(b: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn write_mcap_record(opcode: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(opcode);
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(body);
}

fn encode_schema_body(schema: &McapSchema) -> Vec<u8> {
    let mut b = Vec::with_capacity(14 + schema.name.len() + schema.encoding.len() + schema.data.len());
    b.extend_from_slice(&schema.id.to_le_bytes());
    write_mcap_string(&schema.name, &mut b);
    write_mcap_string(&schema.encoding, &mut b);
    write_mcap_bytes(&schema.data, &mut b);
    b
}

fn encode_channel_body(ch: &McapChannel) -> Vec<u8> {
    let mut meta_bytes = Vec::new();
    for (k, v) in &ch.metadata {
        write_mcap_string(k, &mut meta_bytes);
        write_mcap_string(v, &mut meta_bytes);
    }
    let mut b = Vec::with_capacity(
        16 + ch.topic.len() + ch.message_encoding.len() + meta_bytes.len(),
    );
    b.extend_from_slice(&ch.id.to_le_bytes());
    b.extend_from_slice(&ch.schema_id.to_le_bytes());
    write_mcap_string(&ch.topic, &mut b);
    write_mcap_string(&ch.message_encoding, &mut b);
    b.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
    b.extend_from_slice(&meta_bytes);
    b
}

fn encode_message_body(msg: &McapMessage) -> Vec<u8> {
    let mut b = Vec::with_capacity(22 + msg.data.len());
    b.extend_from_slice(&msg.channel_id.to_le_bytes());
    b.extend_from_slice(&msg.sequence.to_le_bytes());
    b.extend_from_slice(&msg.log_time.to_le_bytes());
    b.extend_from_slice(&msg.publish_time.to_le_bytes());
    b.extend_from_slice(&msg.data);
    b
}

fn encode_statistics_body(stats: &McapStatistics) -> Vec<u8> {
    let mut map_bytes = Vec::with_capacity(stats.channel_message_counts.len() * 10);
    for (&cid, &cnt) in &stats.channel_message_counts {
        map_bytes.extend_from_slice(&cid.to_le_bytes());
        map_bytes.extend_from_slice(&cnt.to_le_bytes());
    }
    let mut b = Vec::with_capacity(46 + map_bytes.len());
    b.extend_from_slice(&stats.message_count.to_le_bytes());
    b.extend_from_slice(&stats.schema_count.to_le_bytes());
    b.extend_from_slice(&stats.channel_count.to_le_bytes());
    b.extend_from_slice(&stats.attachment_count.to_le_bytes());
    b.extend_from_slice(&stats.metadata_count.to_le_bytes());
    b.extend_from_slice(&stats.chunk_count.to_le_bytes());
    b.extend_from_slice(&stats.message_start_time.to_le_bytes());
    b.extend_from_slice(&stats.message_end_time.to_le_bytes());
    b.extend_from_slice(&(map_bytes.len() as u32).to_le_bytes());
    b.extend_from_slice(&map_bytes);
    b
}

// ============================================================================
// 4. Official MCAP v0 Binary Writer (`McapWriter`)
// ============================================================================

/// Streaming pure-Rust **MCAP v0** binary writer supporting unchunked and chunked
/// (`None`, `LZ4` Frame, `Zstd`) encoding with exact IEEE CRC-32 and Summary `Statistics`.
pub struct McapWriter {
    opts: McapWriteOptions,
    out: Vec<u8>,
    chunk_buf: Vec<u8>,
    chunk_start_time: u64,
    chunk_end_time: u64,
    chunk_has_messages: bool,
    schemas: BTreeMap<u16, McapSchema>,
    channels: BTreeMap<u16, McapChannel>,
    stats: McapStatistics,
    next_schema_id: u16,
    next_channel_id: u16,
    finished: bool,
}

impl McapWriter {
    /// Start a new MCAP v0 buffer with header metadata and compression options.
    pub fn new(header: McapHeader, opts: McapWriteOptions) -> Self {
        let mut out = Vec::with_capacity(64 * 1024);
        out.extend_from_slice(MCAP_MAGIC);

        let mut hbody = Vec::with_capacity(8 + header.profile.len() + header.library.len());
        write_mcap_string(&header.profile, &mut hbody);
        write_mcap_string(&header.library, &mut hbody);
        write_mcap_record(OP_HEADER, &hbody, &mut out);

        Self {
            opts,
            out,
            chunk_buf: Vec::new(),
            chunk_start_time: u64::MAX,
            chunk_end_time: 0,
            chunk_has_messages: false,
            schemas: BTreeMap::new(),
            channels: BTreeMap::new(),
            stats: McapStatistics {
                message_start_time: u64::MAX,
                ..Default::default()
            },
            next_schema_id: 1,
            next_channel_id: 1,
            finished: false,
        }
    }

    /// Register a `Schema (0x03)` record and return its assigned non-zero `schema_id`.
    pub fn add_schema(&mut self, name: &str, encoding: &str, data: &[u8]) -> Result<u16> {
        if self.finished {
            return Err(DbError::InvalidArgument("McapWriter already finished".into()));
        }
        let id = self.next_schema_id;
        self.next_schema_id = self
            .next_schema_id
            .checked_add(1)
            .ok_or_else(|| DbError::InvalidArgument("MCAP schema_id overflow".into()))?;
        let schema = McapSchema {
            id,
            name: name.to_string(),
            encoding: encoding.to_string(),
            data: data.to_vec(),
        };
        let body = encode_schema_body(&schema);
        if self.opts.use_chunks {
            write_mcap_record(OP_SCHEMA, &body, &mut self.chunk_buf);
        } else {
            write_mcap_record(OP_SCHEMA, &body, &mut self.out);
        }
        self.schemas.insert(id, schema);
        self.stats.schema_count = self.schemas.len() as u16;
        Ok(id)
    }

    /// Register a `Channel (0x04)` record and return its assigned `channel_id`.
    pub fn add_channel(
        &mut self,
        schema_id: u16,
        topic: &str,
        message_encoding: &str,
        metadata: BTreeMap<String, String>,
    ) -> Result<u16> {
        if self.finished {
            return Err(DbError::InvalidArgument("McapWriter already finished".into()));
        }
        if schema_id != 0 && !self.schemas.contains_key(&schema_id) {
            return Err(DbError::InvalidArgument(format!(
                "MCAP channel references unknown schema_id {schema_id}"
            )));
        }
        let id = self.next_channel_id;
        self.next_channel_id = self
            .next_channel_id
            .checked_add(1)
            .ok_or_else(|| DbError::InvalidArgument("MCAP channel_id overflow".into()))?;
        let ch = McapChannel {
            id,
            schema_id,
            topic: topic.to_string(),
            message_encoding: message_encoding.to_string(),
            metadata,
        };
        let body = encode_channel_body(&ch);
        if self.opts.use_chunks {
            write_mcap_record(OP_CHANNEL, &body, &mut self.chunk_buf);
        } else {
            write_mcap_record(OP_CHANNEL, &body, &mut self.out);
        }
        self.channels.insert(id, ch);
        self.stats.channel_count = self.channels.len() as u32;
        Ok(id)
    }

    /// Append a `Message (0x05)` record.
    pub fn write_message(&mut self, msg: &McapMessage) -> Result<()> {
        if self.finished {
            return Err(DbError::InvalidArgument("McapWriter already finished".into()));
        }
        if !self.channels.contains_key(&msg.channel_id) {
            return Err(DbError::InvalidArgument(format!(
                "MCAP message references unknown channel_id {}",
                msg.channel_id
            )));
        }
        let body = encode_message_body(msg);
        if body.len() > MAX_MCAP_RECORD_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "MCAP message size {} exceeds MAX_MCAP_RECORD_BYTES ({MAX_MCAP_RECORD_BYTES})",
                body.len()
            )));
        }

        self.stats.message_count += 1;
        *self
            .stats
            .channel_message_counts
            .entry(msg.channel_id)
            .or_insert(0) += 1;
        if msg.log_time < self.stats.message_start_time {
            self.stats.message_start_time = msg.log_time;
        }
        if msg.log_time > self.stats.message_end_time {
            self.stats.message_end_time = msg.log_time;
        }

        if self.opts.use_chunks {
            write_mcap_record(OP_MESSAGE, &body, &mut self.chunk_buf);
            if msg.log_time < self.chunk_start_time {
                self.chunk_start_time = msg.log_time;
            }
            if msg.log_time > self.chunk_end_time {
                self.chunk_end_time = msg.log_time;
            }
            self.chunk_has_messages = true;
            if self.chunk_buf.len() >= self.opts.chunk_target_bytes.max(1024) {
                self.flush_chunk()?;
            }
        } else {
            write_mcap_record(OP_MESSAGE, &body, &mut self.out);
        }
        Ok(())
    }

    /// Flush the current buffered chunk into a `Chunk (0x06)` record with exact IEEE CRC-32.
    pub fn flush_chunk(&mut self) -> Result<()> {
        if self.chunk_buf.is_empty() {
            return Ok(());
        }
        let uncompressed_size = self.chunk_buf.len() as u64;
        let uncompressed_crc = crc32_ieee(&self.chunk_buf);
        let compressed: Vec<u8> = match self.opts.compression {
            McapCompression::None => self.chunk_buf.clone(),
            McapCompression::Lz4 => lz4_frame_compress(&self.chunk_buf),
            McapCompression::Zstd => zstd::bulk::compress(&self.chunk_buf, 3)
                .map_err(|e| DbError::Codec(format!("MCAP zstd compress error: {e}")))?,
        };
        let comp_name = self.opts.compression.as_str();
        let start_t = if self.chunk_has_messages {
            self.chunk_start_time
        } else {
            0
        };
        let end_t = if self.chunk_has_messages {
            self.chunk_end_time
        } else {
            0
        };

        let mut body = Vec::with_capacity(40 + comp_name.len() + compressed.len());
        body.extend_from_slice(&start_t.to_le_bytes());
        body.extend_from_slice(&end_t.to_le_bytes());
        body.extend_from_slice(&uncompressed_size.to_le_bytes());
        body.extend_from_slice(&uncompressed_crc.to_le_bytes());
        write_mcap_string(comp_name, &mut body);
        // Official MCAP v0 spec: Chunk.records is u64-length-prefixed!
        body.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        body.extend_from_slice(&compressed);

        write_mcap_record(OP_CHUNK, &body, &mut self.out);
        self.stats.chunk_count += 1;
        self.chunk_buf.clear();
        self.chunk_start_time = u64::MAX;
        self.chunk_end_time = 0;
        self.chunk_has_messages = false;
        Ok(())
    }

    /// Finalize the MCAP v0 file (`DataEnd 0x0F`, Summary Schemas/Channels/`Statistics 0x0B`,
    /// `Footer 0x02` with exact `summary_crc`, and trailing `\x89MCAP0\r\n` magic).
    pub fn finish(mut self) -> Result<Vec<u8>> {
        if self.finished {
            return Ok(self.out);
        }
        self.flush_chunk()?;
        self.finished = true;

        if self.stats.message_count == 0 {
            self.stats.message_start_time = 0;
            self.stats.message_end_time = 0;
        }

        // DataEnd (0x0F): IEEE CRC-32 of all bytes from file start up to DataEnd record
        let data_crc = crc32_ieee(&self.out);
        write_mcap_record(OP_DATA_END, &data_crc.to_le_bytes(), &mut self.out);

        // Summary section
        let summary_start = self.out.len() as u64;
        for schema in self.schemas.values() {
            let body = encode_schema_body(schema);
            write_mcap_record(OP_SCHEMA, &body, &mut self.out);
        }
        for ch in self.channels.values() {
            let body = encode_channel_body(ch);
            write_mcap_record(OP_CHANNEL, &body, &mut self.out);
        }
        let stats_body = encode_statistics_body(&self.stats);
        write_mcap_record(OP_STATISTICS, &stats_body, &mut self.out);

        // Footer (0x02): opcode(1) + len(8, =20) + summary_start(8) + summary_offset_start(8) + summary_crc(4)
        let mut footer_prefix = Vec::with_capacity(25);
        footer_prefix.push(OP_FOOTER);
        footer_prefix.extend_from_slice(&20u64.to_le_bytes());
        footer_prefix.extend_from_slice(&summary_start.to_le_bytes());
        footer_prefix.extend_from_slice(&0u64.to_le_bytes()); // summary_offset_start
        self.out.extend_from_slice(&footer_prefix);

        let summary_crc = crc32_ieee(&self.out[summary_start as usize..]);
        self.out.extend_from_slice(&summary_crc.to_le_bytes());
        self.out.extend_from_slice(MCAP_MAGIC);
        Ok(self.out)
    }
}

// ============================================================================
// 5. Bounded DoS-Safe MCAP v0 Binary Reader (`read_mcap`)
// ============================================================================

fn read_u16_le(src: &[u8], pos: &mut usize) -> Result<u16> {
    if pos.checked_add(2).is_none_or(|e| e > src.len()) {
        return Err(DbError::Codec("MCAP unexpected EOF reading u16".into()));
    }
    let v = u16::from_le_bytes([src[*pos], src[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn read_u32_le(src: &[u8], pos: &mut usize) -> Result<u32> {
    if pos.checked_add(4).is_none_or(|e| e > src.len()) {
        return Err(DbError::Codec("MCAP unexpected EOF reading u32".into()));
    }
    let v = u32::from_le_bytes([src[*pos], src[*pos + 1], src[*pos + 2], src[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

fn read_u64_le(src: &[u8], pos: &mut usize) -> Result<u64> {
    if pos.checked_add(8).is_none_or(|e| e > src.len()) {
        return Err(DbError::Codec("MCAP unexpected EOF reading u64".into()));
    }
    let v = u64::from_le_bytes([
        src[*pos],
        src[*pos + 1],
        src[*pos + 2],
        src[*pos + 3],
        src[*pos + 4],
        src[*pos + 5],
        src[*pos + 6],
        src[*pos + 7],
    ]);
    *pos += 8;
    Ok(v)
}

fn read_mcap_string(src: &[u8], pos: &mut usize) -> Result<String> {
    let len = read_u32_le(src, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DbError::Codec("MCAP string offset overflow".into()))?;
    if end > src.len() {
        return Err(DbError::Codec("MCAP truncated string".into()));
    }
    let s = std::str::from_utf8(&src[*pos..end])
        .map_err(|e| DbError::Codec(format!("MCAP invalid UTF-8 string: {e}")))?
        .to_string();
    *pos = end;
    Ok(s)
}

fn read_mcap_bytes(src: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    let len = read_u32_le(src, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DbError::Codec("MCAP bytes offset overflow".into()))?;
    if end > src.len() {
        return Err(DbError::Codec("MCAP truncated bytes field".into()));
    }
    let b = src[*pos..end].to_vec();
    *pos = end;
    Ok(b)
}

fn parse_schema_body(body: &[u8]) -> Result<McapSchema> {
    let mut pos = 0usize;
    let id = read_u16_le(body, &mut pos)?;
    if id == 0 {
        return Err(DbError::Codec(
            "MCAP Schema id 0 is reserved and invalid".into(),
        ));
    }
    let name = read_mcap_string(body, &mut pos)?;
    let encoding = read_mcap_string(body, &mut pos)?;
    let data = read_mcap_bytes(body, &mut pos)?;
    Ok(McapSchema {
        id,
        name,
        encoding,
        data,
    })
}

fn insert_schema_checked(schemas: &mut BTreeMap<u16, McapSchema>, s: McapSchema) -> Result<()> {
    if let Some(existing) = schemas.get(&s.id) {
        if existing != &s {
            return Err(DbError::Corruption(format!(
                "MCAP conflicting duplicate schema definition for id {}",
                s.id
            )));
        }
        return Ok(());
    }
    schemas.insert(s.id, s);
    Ok(())
}

fn insert_channel_checked(channels: &mut BTreeMap<u16, McapChannel>, c: McapChannel) -> Result<()> {
    if let Some(existing) = channels.get(&c.id) {
        if existing != &c {
            return Err(DbError::Corruption(format!(
                "MCAP conflicting duplicate channel definition for id {}",
                c.id
            )));
        }
        return Ok(());
    }
    channels.insert(c.id, c);
    Ok(())
}

fn parse_channel_body(body: &[u8]) -> Result<McapChannel> {
    let mut pos = 0usize;
    let id = read_u16_le(body, &mut pos)?;
    let schema_id = read_u16_le(body, &mut pos)?;
    let topic = read_mcap_string(body, &mut pos)?;
    let message_encoding = read_mcap_string(body, &mut pos)?;
    let map_len = read_u32_le(body, &mut pos)? as usize;
    let map_end = pos
        .checked_add(map_len)
        .ok_or_else(|| DbError::Codec("MCAP channel metadata overflow".into()))?;
    if map_end > body.len() {
        return Err(DbError::Codec("MCAP truncated channel metadata".into()));
    }
    let mut metadata = BTreeMap::new();
    while pos < map_end {
        let k = read_mcap_string(body, &mut pos)?;
        let v = read_mcap_string(body, &mut pos)?;
        if pos > map_end {
            return Err(DbError::Codec("MCAP channel metadata overran map_len".into()));
        }
        metadata.insert(k, v);
    }
    Ok(McapChannel {
        id,
        schema_id,
        topic,
        message_encoding,
        metadata,
    })
}

fn parse_message_body(body: &[u8]) -> Result<McapMessage> {
    if body.len() < 22 {
        return Err(DbError::Codec("MCAP message body shorter than 22 bytes".into()));
    }
    let mut pos = 0usize;
    let channel_id = read_u16_le(body, &mut pos)?;
    let sequence = read_u32_le(body, &mut pos)?;
    let log_time = read_u64_le(body, &mut pos)?;
    let publish_time = read_u64_le(body, &mut pos)?;
    let data = body[pos..].to_vec();
    Ok(McapMessage {
        channel_id,
        sequence,
        log_time,
        publish_time,
        data,
    })
}

fn parse_statistics_body(body: &[u8]) -> Result<McapStatistics> {
    let mut pos = 0usize;
    let message_count = read_u64_le(body, &mut pos)?;
    let schema_count = read_u16_le(body, &mut pos)?;
    let channel_count = read_u32_le(body, &mut pos)?;
    let attachment_count = read_u32_le(body, &mut pos)?;
    let metadata_count = read_u32_le(body, &mut pos)?;
    let chunk_count = read_u32_le(body, &mut pos)?;
    let message_start_time = read_u64_le(body, &mut pos)?;
    let message_end_time = read_u64_le(body, &mut pos)?;
    if (message_start_time != 0 || message_end_time != 0) && message_start_time > message_end_time {
        return Err(DbError::Codec(format!(
            "MCAP statistics message_start_time ({message_start_time}) > message_end_time ({message_end_time})"
        )));
    }
    let map_len = read_u32_le(body, &mut pos)? as usize;
    let map_end = pos
        .checked_add(map_len)
        .ok_or_else(|| DbError::Codec("MCAP statistics map overflow".into()))?;
    if map_end > body.len() || !map_len.is_multiple_of(10) {
        return Err(DbError::Codec("MCAP malformed statistics channel_message_counts".into()));
    }
    let mut channel_message_counts = BTreeMap::new();
    while pos < map_end {
        let cid = read_u16_le(body, &mut pos)?;
        let cnt = read_u64_le(body, &mut pos)?;
        channel_message_counts.insert(cid, cnt);
    }
    Ok(McapStatistics {
        message_count,
        schema_count,
        channel_count,
        attachment_count,
        metadata_count,
        chunk_count,
        message_start_time,
        message_end_time,
        channel_message_counts,
    })
}

fn parse_inner_chunk_records(
    raw: &[u8],
    schemas: &mut BTreeMap<u16, McapSchema>,
    channels: &mut BTreeMap<u16, McapChannel>,
    messages: &mut Vec<McapMessage>,
    record_counter: &mut usize,
) -> Result<()> {
    let mut pos = 0usize;
    while pos < raw.len() {
        *record_counter += 1;
        if *record_counter > MAX_MCAP_RECORDS {
            return Err(DbError::PayloadTooLarge(
                "MCAP record count exceeds MAX_MCAP_RECORDS".into(),
            ));
        }
        if pos + 9 > raw.len() {
            return Err(DbError::Codec("MCAP truncated inner chunk record header".into()));
        }
        let op = raw[pos];
        pos += 1;
        let rec_len_u64 = read_u64_le(raw, &mut pos)?;
        if rec_len_u64 > MAX_MCAP_RECORD_BYTES as u64 {
            return Err(DbError::PayloadTooLarge(format!(
                "MCAP inner record length {rec_len_u64} exceeds MAX_MCAP_RECORD_BYTES"
            )));
        }
        let rec_len = usize::try_from(rec_len_u64)
            .map_err(|_| DbError::PayloadTooLarge("MCAP inner record length exceeds usize".into()))?;
        let end = pos
            .checked_add(rec_len)
            .ok_or_else(|| DbError::Codec("MCAP inner record offset overflow".into()))?;
        if end > raw.len() {
            return Err(DbError::Codec("MCAP truncated inner chunk record body".into()));
        }
        let body = &raw[pos..end];
        pos = end;

        match op {
            OP_SCHEMA => {
                let s = parse_schema_body(body)?;
                insert_schema_checked(schemas, s)?;
            }
            OP_CHANNEL => {
                let c = parse_channel_body(body)?;
                insert_channel_checked(channels, c)?;
            }
            OP_MESSAGE => {
                messages.push(parse_message_body(body)?);
            }
            OP_CHUNK => {
                return Err(DbError::Corruption(
                    "MCAP nested Chunk record inside Chunk is forbidden".into(),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Returns `true` when `data` uses official MCAP v0 spec `DataEnd` (`0x0F`) or a linked-block
/// LZ4 chunk (`B.Indep = 0`) that releases prior to `MCAP_SPEC_DECODE_CAPABILITY` cannot decode.
/// Bounded and DoS-safe; malformed or truncated inputs return `false` so the regular decoder
/// reports the exact error.
pub(crate) fn mcap_bytes_require_spec_decode(data: &[u8]) -> bool {
    if data.len() < MCAP_MAGIC.len() * 2
        || &data[..8] != MCAP_MAGIC
        || &data[data.len() - 8..] != MCAP_MAGIC
    {
        return false;
    }
    let body_end = data.len() - 8;
    let mut pos = 8usize;
    let mut record_counter = 0usize;
    while pos < body_end {
        record_counter += 1;
        if record_counter > MAX_MCAP_RECORDS || pos + 9 > body_end {
            return false;
        }
        let op = data[pos];
        pos += 1;
        let Ok(rec_len_u64) = read_u64_le(data, &mut pos) else {
            return false;
        };
        if rec_len_u64 > MAX_MCAP_RECORD_BYTES as u64 {
            return false;
        }
        let Ok(rec_len) = usize::try_from(rec_len_u64) else {
            return false;
        };
        let Some(end) = pos.checked_add(rec_len) else {
            return false;
        };
        if end > body_end {
            return false;
        }
        let body = &data[pos..end];
        pos = end;

        match op {
            OP_DATA_END => return true,
            OP_CHUNK => {
                let mut p = 28usize;
                if p > body.len() {
                    return false;
                }
                let Ok(comp_str) = read_mcap_string(body, &mut p) else {
                    return false;
                };
                let Ok(records_len) = read_u64_le(body, &mut p) else {
                    return false;
                };
                let Ok(records_len_usize) = usize::try_from(records_len) else {
                    return false;
                };
                let Some(rec_end) = p.checked_add(records_len_usize) else {
                    return false;
                };
                if rec_end > body.len() {
                    return false;
                }
                if matches!(McapCompression::parse(&comp_str), Ok(McapCompression::Lz4)) {
                    let comp_payload = &body[p..rec_end];
                    if comp_payload.len() >= 7
                        && comp_payload[0..4] == LZ4_FRAME_MAGIC
                        && (comp_payload[4] >> 6) == 0b01
                        && (comp_payload[4] & 0x20) == 0
                    {
                        return true;
                    }
                }
            }
            OP_FOOTER => break,
            _ => {}
        }
    }
    false
}

fn is_zstd_oom_error(msg: &str) -> bool {
    msg.ends_with("not enough memory")
        || ((msg.starts_with("Zstd decoder init error: ")
            || msg.starts_with("Zstd decode error: "))
            && msg.ends_with("out of memory"))
}

/// Map malformed-input `read_mcap` errors (`Codec` and `Corruption`) to `InvalidArgument`
/// while preserving zstd allocation failures as server faults.
pub(crate) fn map_mcap_read_error(err: DbError) -> DbError {
    match err {
        DbError::Codec(m) => DbError::InvalidArgument(m),
        DbError::Corruption(m) if !is_zstd_oom_error(&m) => DbError::InvalidArgument(m),
        other => other,
    }
}

/// Read and strictly verify an **MCAP v0** binary file buffer (bounds-checked, cumulative zip-bomb
/// safe, verifying leading/trailing magic, chunk IEEE CRC-32, `DataEnd` CRC-32, and `Footer`
/// summary CRC-32). Permits spec-optional `crc == 0` ("CRC omitted") fields.
pub fn read_mcap(data: &[u8]) -> Result<McapEpisode> {
    read_mcap_inner(data, false)
}

/// Read and verify an **MCAP v0** binary file buffer in **strict integrity mode**, rejecting any
/// chunk, `DataEnd`, or `Footer` record that disables checksum verification via `crc == 0`.
pub fn read_mcap_strict(data: &[u8]) -> Result<McapEpisode> {
    read_mcap_inner(data, true)
}

fn read_mcap_inner(data: &[u8], strict_crc: bool) -> Result<McapEpisode> {
    if data.len() < MCAP_MAGIC.len() * 2 {
        return Err(DbError::Codec("MCAP file shorter than leading + trailing magic".into()));
    }
    if &data[..8] != MCAP_MAGIC {
        return Err(DbError::Codec("invalid MCAP leading magic".into()));
    }
    if &data[data.len() - 8..] != MCAP_MAGIC {
        return Err(DbError::Codec("invalid or truncated MCAP trailing magic".into()));
    }

    let body_end = data.len() - 8;
    let mut pos = 8usize;
    let mut header: Option<McapHeader> = None;
    let mut footer: Option<McapFooter> = None;
    let mut schemas = BTreeMap::new();
    let mut channels = BTreeMap::new();
    let mut messages = Vec::new();
    let mut statistics: Option<McapStatistics> = None;
    let mut chunks_read = 0u32;
    let spec_mcap_decode = mcap_spec_decode_enabled();
    let mut in_summary = false;
    let mut actual_summary_start: Option<u64> = None;
    let mut legacy_data_end: Option<(usize, u64, u32)> = None;
    let mut message_or_chunk_after_legacy_end = false;
    let mut record_counter = 0usize;
    let mut total_uncompressed_bytes = 0usize;

    while pos < body_end {
        record_counter += 1;
        if record_counter > MAX_MCAP_RECORDS {
            return Err(DbError::PayloadTooLarge(
                "MCAP record count exceeds MAX_MCAP_RECORDS".into(),
            ));
        }
        let rec_start = pos;
        if pos + 9 > body_end {
            return Err(DbError::Codec("MCAP truncated record header".into()));
        }
        let op = data[pos];
        pos += 1;
        let rec_len_u64 = read_u64_le(data, &mut pos)?;
        if rec_len_u64 > MAX_MCAP_RECORD_BYTES as u64 {
            return Err(DbError::PayloadTooLarge(format!(
                "MCAP record length {rec_len_u64} exceeds MAX_MCAP_RECORD_BYTES ({MAX_MCAP_RECORD_BYTES})"
            )));
        }
        let rec_len = usize::try_from(rec_len_u64)
            .map_err(|_| DbError::PayloadTooLarge("MCAP record length exceeds usize".into()))?;
        let end = pos
            .checked_add(rec_len)
            .ok_or_else(|| DbError::Codec("MCAP record end overflow".into()))?;
        if end > body_end {
            return Err(DbError::Codec("MCAP truncated record body".into()));
        }
        let body = &data[pos..end];
        pos = end;

        match op {
            OP_HEADER => {
                let mut p = 0usize;
                let profile = read_mcap_string(body, &mut p)?;
                let library = read_mcap_string(body, &mut p)?;
                header = Some(McapHeader { profile, library });
            }
            OP_SCHEMA => {
                let s = parse_schema_body(body)?;
                insert_schema_checked(&mut schemas, s)?;
            }
            OP_CHANNEL => {
                let c = parse_channel_body(body)?;
                insert_channel_checked(&mut channels, c)?;
            }
            OP_MESSAGE => {
                if in_summary {
                    return Err(DbError::Corruption(
                        "MCAP Message record is forbidden inside summary section".into(),
                    ));
                }
                if legacy_data_end.is_some() {
                    message_or_chunk_after_legacy_end = true;
                }
                messages.push(parse_message_body(body)?);
            }
            OP_CHUNK => {
                if in_summary {
                    return Err(DbError::Corruption(
                        "MCAP Chunk record is forbidden inside summary section".into(),
                    ));
                }
                if legacy_data_end.is_some() {
                    message_or_chunk_after_legacy_end = true;
                }
                let mut p = 0usize;
                let start_t = read_u64_le(body, &mut p)?;
                let end_t = read_u64_le(body, &mut p)?;
                if (start_t != 0 || end_t != 0) && start_t > end_t {
                    return Err(DbError::Codec(format!(
                        "MCAP chunk message_start_time ({start_t}) > message_end_time ({end_t})"
                    )));
                }
                let uncompressed_size = read_u64_le(body, &mut p)?;
                let uncompressed_crc = read_u32_le(body, &mut p)?;
                let comp_str = read_mcap_string(body, &mut p)?;
                let records_len = read_u64_le(body, &mut p)?;

                if uncompressed_size > MAX_MCAP_CHUNK_UNCOMPRESSED as u64 {
                    return Err(DbError::PayloadTooLarge(format!(
                        "MCAP chunk uncompressed_size {uncompressed_size} exceeds safety cap {MAX_MCAP_CHUNK_UNCOMPRESSED}"
                    )));
                }
                let remaining_budget = MAX_MCAP_TOTAL_UNCOMPRESSED
                    .saturating_sub(total_uncompressed_bytes);
                if uncompressed_size > remaining_budget as u64 {
                    return Err(DbError::PayloadTooLarge(format!(
                        "MCAP cumulative uncompressed chunk bytes ({total_uncompressed_bytes} + {uncompressed_size}) exceeds safety cap {MAX_MCAP_TOTAL_UNCOMPRESSED}"
                    )));
                }
                let uncompressed_size_usize = usize::try_from(uncompressed_size).map_err(|_| {
                    DbError::PayloadTooLarge("MCAP chunk uncompressed_size exceeds usize".into())
                })?;
                let records_len_usize = usize::try_from(records_len)
                    .map_err(|_| DbError::Codec("MCAP chunk records_len exceeds usize".into()))?;
                let rec_end = p
                    .checked_add(records_len_usize)
                    .ok_or_else(|| DbError::Codec("MCAP chunk records offset overflow".into()))?;
                if rec_end > body.len() {
                    return Err(DbError::Codec("MCAP truncated chunk records payload".into()));
                }
                let comp_payload = &body[p..rec_end];
                let comp = McapCompression::parse(&comp_str)?;
                let max_uncomp = uncompressed_size_usize.min(remaining_budget);

                let raw_chunk = match comp {
                    McapCompression::None => {
                        if comp_payload.len() != uncompressed_size_usize {
                            return Err(DbError::Corruption(
                                "MCAP uncompressed chunk size mismatch".into(),
                            ));
                        }
                        comp_payload.to_vec()
                    }
                    McapCompression::Lz4 => lz4_frame_decompress_bounded(comp_payload, max_uncomp)?,
                    McapCompression::Zstd => zstd_decompress_bounded(comp_payload, max_uncomp)?,
                };

                if raw_chunk.len() != uncompressed_size_usize {
                    return Err(DbError::Corruption(format!(
                        "MCAP decompressed chunk size {} != declared {uncompressed_size}",
                        raw_chunk.len()
                    )));
                }
                if uncompressed_crc == 0 {
                    if strict_crc {
                        return Err(DbError::Corruption(
                            "MCAP strict mode rejects chunk with zero/disabled CRC32".into(),
                        ));
                    }
                } else {
                    let actual_crc = crc32_ieee(&raw_chunk);
                    if actual_crc != uncompressed_crc {
                        return Err(DbError::Corruption(format!(
                            "MCAP chunk CRC32 mismatch: expected {uncompressed_crc:#010x}, got {actual_crc:#010x}"
                        )));
                    }
                }
                total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(raw_chunk.len());
                parse_inner_chunk_records(
                    &raw_chunk,
                    &mut schemas,
                    &mut channels,
                    &mut messages,
                    &mut record_counter,
                )?;
                chunks_read += 1;
            }
            OP_DATA_END => {
                if spec_mcap_decode {
                    if in_summary {
                        return Err(DbError::Corruption(
                            "MCAP duplicate DataEnd record".into(),
                        ));
                    }
                    if body.len() != 4 {
                        return Err(DbError::Codec("MCAP DataEnd body must be 4 bytes".into()));
                    }
                    let stored_crc = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    if stored_crc == 0 {
                        if strict_crc {
                            return Err(DbError::Corruption(
                                "MCAP strict mode rejects DataEnd with zero/disabled CRC32".into(),
                            ));
                        }
                    } else {
                        let actual_crc = crc32_ieee(&data[..rec_start]);
                        if actual_crc != stored_crc {
                            return Err(DbError::Corruption(format!(
                                "MCAP DataEnd CRC32 mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
                            )));
                        }
                    }
                    legacy_data_end = None;
                    in_summary = true;
                    actual_summary_start = Some(pos as u64);
                }
            }
            OP_STATISTICS => {
                statistics = Some(parse_statistics_body(body)?);
            }
            OP_FOOTER => {
                if body.len() != 20 {
                    return Err(DbError::Codec("MCAP Footer body must be 20 bytes".into()));
                }
                let mut p = 0usize;
                let summary_start = read_u64_le(body, &mut p)?;
                let summary_offset_start = read_u64_le(body, &mut p)?;
                let summary_crc = read_u32_le(body, &mut p)?;
                if !in_summary
                    && let Some((ld_rec_start, ld_end, ld_crc)) = legacy_data_end
                    && summary_start == ld_end
                {
                    if message_or_chunk_after_legacy_end {
                        return Err(DbError::Corruption(
                            "MCAP Message or Chunk record is forbidden inside summary section"
                                .into(),
                        ));
                    }
                    if ld_crc == 0 {
                        if strict_crc {
                            return Err(DbError::Corruption(
                                "MCAP strict mode rejects DataEnd with zero/disabled CRC32".into(),
                            ));
                        }
                    } else {
                        let actual_crc = crc32_ieee(&data[..ld_rec_start]);
                        if actual_crc != ld_crc {
                            return Err(DbError::Corruption(format!(
                                "MCAP DataEnd CRC32 mismatch: expected {ld_crc:#010x}, got {actual_crc:#010x}"
                            )));
                        }
                    }
                    in_summary = true;
                    actual_summary_start = Some(ld_end);
                }
                if strict_crc && !in_summary {
                    return Err(DbError::Corruption(
                        "MCAP strict mode requires DataEnd before Footer".into(),
                    ));
                }
                if summary_start != 0 && actual_summary_start != Some(summary_start) {
                    return Err(DbError::Corruption(format!(
                        "MCAP Footer summary_start ({summary_start}) does not match actual summary start ({actual_summary_start:?})"
                    )));
                }
                if summary_crc == 0 {
                    if strict_crc {
                        return Err(DbError::Corruption(
                            "MCAP strict mode rejects Footer with zero/disabled summary_crc".into(),
                        ));
                    }
                } else if summary_start != 0 {
                    let s_start = usize::try_from(summary_start).map_err(|_| {
                        DbError::Corruption("MCAP Footer summary_start exceeds usize".into())
                    })?;
                    let crc_end = end - 4; // up through summary_offset_start inside Footer
                    if s_start > crc_end {
                        return Err(DbError::Corruption(
                            "MCAP Footer summary_start exceeds footer offset".into(),
                        ));
                    }
                    let actual = crc32_ieee(&data[s_start..crc_end]);
                    if actual != summary_crc {
                        return Err(DbError::Corruption(format!(
                            "MCAP Footer summary CRC32 mismatch: expected {summary_crc:#010x}, got {actual:#010x}"
                        )));
                    }
                }
                footer = Some(McapFooter {
                    summary_start,
                    summary_offset_start,
                    summary_crc,
                });
                break;
            }
            OP_ATTACHMENT_INDEX => {
                if !spec_mcap_decode {
                    // Unstamped level-1 Multi-Raft apply: keep exact earlier-release semantics
                    // where every 0x0A record is processed immediately as DataEnd (enforcing
                    // duplicate, length, CRC, and no-message/chunk-after-DataEnd checks even
                    // when Footer.summary_start == 0).
                    if in_summary {
                        return Err(DbError::Corruption(
                            "MCAP duplicate DataEnd record".into(),
                        ));
                    }
                    if body.len() != 4 {
                        return Err(DbError::Codec("MCAP DataEnd body must be 4 bytes".into()));
                    }
                    let stored_crc = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    if stored_crc == 0 {
                        if strict_crc {
                            return Err(DbError::Corruption(
                                "MCAP strict mode rejects DataEnd with zero/disabled CRC32".into(),
                            ));
                        }
                    } else {
                        let actual_crc = crc32_ieee(&data[..rec_start]);
                        if actual_crc != stored_crc {
                            return Err(DbError::Corruption(format!(
                                "MCAP DataEnd CRC32 mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
                            )));
                        }
                    }
                    in_summary = true;
                    actual_summary_start = Some(pos as u64);
                } else if !in_summary && body.len() == 4 && legacy_data_end.is_none() {
                    // Legacy writers emitted DataEnd as opcode 0x0A with a 4-byte CRC-32 body
                    // immediately before summary_start. Spec AttachmentIndex records belong in the
                    // summary and are larger than 4 bytes, so defer an unambiguous pre-summary
                    // candidate until Footer instead of skipping legacy files.
                    let stored_crc = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    legacy_data_end = Some((rec_start, pos as u64, stored_crc));
                }
            }
            OP_MESSAGE_INDEX
            | OP_CHUNK_INDEX
            | OP_ATTACHMENT
            | OP_METADATA
            | OP_METADATA_INDEX
            | OP_SUMMARY_OFFSET => {
                // Valid optional MCAP records safely skipped after strict bounds check
            }
            _ => {
                // Unknown future extension opcodes are skipped safely per MCAP v0 spec
            }
        }
    }

    let header = header.ok_or_else(|| DbError::Codec("MCAP missing required Header record".into()))?;
    let footer = footer.ok_or_else(|| DbError::Codec("MCAP missing required Footer record".into()))?;
    if pos != body_end {
        return Err(DbError::Corruption(
            "MCAP trailing unexpected bytes after Footer before trailing magic".into(),
        ));
    }

    Ok(McapEpisode {
        header,
        footer,
        schemas,
        channels,
        messages,
        statistics,
        chunks_read,
    })
}

// ============================================================================
// 6. Multi-Sensor Hardware-Clock `ASOF` Synchronizer (`sync_multi_sensor_episode`)
// ============================================================================

/// Temporal alignment strategy for multi-sensor hardware-clock `ASOF` synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AsofMode {
    /// Strictly causal backward ASOF: latest sample with `ts <= master_ts` within `max_skew_ns`.
    /// Prevents future leakage in imitation learning / RL / autonomous driving control.
    #[default]
    Backward,
    /// Nearest-neighbor ASOF: closest sample `|ts - master_ts| <= max_skew_ns` (ties prefer backward).
    Nearest,
}

/// Configuration for [`sync_multi_sensor_episode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsofSyncConfig {
    /// Reference clock topic (e.g., `"/cam/front_center"` or `"/planner/tick"`).
    pub master_topic: String,
    /// Auxiliary sensor topics to align; if empty, all other topics in the episode are aligned.
    pub sensor_topics: Vec<String>,
    /// `Backward` (causal) or `Nearest` hardware-clock alignment.
    pub mode: AsofMode,
    /// Default maximum permitted absolute skew in nanoseconds (e.g., `50_000_000` = 50 ms).
    pub max_skew_ns: u64,
    /// Optional per-topic max skew overrides in nanoseconds (e.g., 2 ms for 1 kHz IMU, 100 ms for 10 Hz LiDAR).
    pub topic_max_skew_ns: BTreeMap<String, u64>,
    /// Use `publish_time` (hardware capture clock) when `true`, else `log_time`.
    pub use_publish_time: bool,
    /// If `true`, drop master frames where any requested auxiliary sensor lacked a match within skew.
    pub drop_incomplete_frames: bool,
}

impl AsofSyncConfig {
    pub fn new(master_topic: impl Into<String>, max_skew_ns: u64) -> Self {
        Self {
            master_topic: master_topic.into(),
            sensor_topics: Vec::new(),
            mode: AsofMode::Backward,
            max_skew_ns,
            topic_max_skew_ns: BTreeMap::new(),
            use_publish_time: true,
            drop_incomplete_frames: false,
        }
    }

    #[inline]
    fn skew_limit_for(&self, topic: &str) -> u64 {
        self.topic_max_skew_ns
            .get(topic)
            .copied()
            .unwrap_or(self.max_skew_ns)
    }
}

/// Aligned sensor message matched to a master clock tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncedSensorSample {
    pub topic: String,
    pub channel_id: u16,
    pub sequence: u32,
    pub timestamp_ns: u64,
    /// Signed clock skew `sample_timestamp_ns - master_timestamp_ns` (always `<= 0` in `Backward` mode).
    pub skew_ns: i64,
    /// Zero-copy shared payload reference (prevents O(N_master * payload_size) memory amplification).
    pub payload: Arc<[u8]>,
}

/// One time-aligned multi-sensor robotics/autonomous-driving frame anchored on `master_topic`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncedSensorFrame {
    pub frame_index: u32,
    pub master_topic: String,
    pub master_timestamp_ns: u64,
    /// `log_time` of the master message, which the alignment does not read when
    /// [`AsofSyncConfig::use_publish_time`] is set.
    pub master_log_time_ns: u64,
    pub master_sequence: u32,
    /// Zero-copy shared master payload reference.
    pub master_payload: Arc<[u8]>,
    pub sensors: BTreeMap<String, SyncedSensorSample>,
    pub missing_topics: Vec<String>,
    pub max_abs_skew_ns: u64,
}

/// Per-topic synchronization quality metrics.
#[derive(Debug, Clone, PartialEq)]
pub struct TopicSyncMetrics {
    pub matched_frames: usize,
    pub missing_frames: usize,
    pub mean_abs_skew_ns: f64,
    pub max_abs_skew_ns: u64,
}

/// Aggregate synchronization diagnostics for an episode.
#[derive(Debug, Clone, PartialEq)]
pub struct AsofSyncStats {
    pub total_master_frames: usize,
    pub emitted_frames: usize,
    pub complete_frames: usize,
    pub total_messages_scanned: usize,
    pub per_topic: BTreeMap<String, TopicSyncMetrics>,
}

/// Output of [`sync_multi_sensor_episode`].
#[derive(Debug, Clone, PartialEq)]
pub struct SyncedEpisode {
    pub frames: Vec<SyncedSensorFrame>,
    pub stats: AsofSyncStats,
}

impl SyncedEpisode {
    /// Bridge synchronized MCAP frames into TrajectDB's native [`SensorFrame`] structs for
    /// storage, Merkle-DAG indexing, or VLA training export.
    pub fn to_sensor_frames(
        &self,
        embodiment_id: &str,
        episode_id: &str,
        trace_id: TraceId,
        control_hz: f32,
    ) -> Vec<SensorFrame> {
        self.frames
            .iter()
            .map(|f| {
                let mut attributes = BTreeMap::new();
                attributes.insert(
                    "master_topic".into(),
                    JsonValue::String(f.master_topic.clone()),
                );
                attributes.insert(
                    "max_abs_skew_ns".into(),
                    JsonValue::Int(i64::try_from(f.max_abs_skew_ns).unwrap_or(i64::MAX)),
                );
                attributes.insert(
                    "synced_sensor_count".into(),
                    JsonValue::Int(f.sensors.len() as i64),
                );
                let mut skew_map = BTreeMap::new();
                for (topic, sample) in &f.sensors {
                    skew_map.insert(topic.clone(), JsonValue::Int(sample.skew_ns));
                }
                attributes.insert("sensor_skews_ns".into(), JsonValue::Object(skew_map));

                SensorFrame {
                    frame_id: format!("{episode_id}_f{:06}", f.frame_index),
                    embodiment_id: embodiment_id.to_string(),
                    episode_id: episode_id.to_string(),
                    trace_id,
                    step_index: f.frame_index,
                    timestamp_ns: f.master_timestamp_ns,
                    control_hz,
                    joint_positions: Vec::new(),
                    joint_velocities: Vec::new(),
                    joint_torques: Vec::new(),
                    ee_pose: [0.0; 7],
                    action_chunk: Vec::new(),
                    modal_blob_refs: BTreeMap::new(),
                    task_instruction: String::new(),
                    vla_latency_ms: 0.0,
                    safety_interlock_triggered: false,
                    battery_pct: 100.0,
                    thermal_c: 35.0,
                    reward: None,
                    is_terminal: false,
                    attributes,
                }
            })
            .collect()
    }
}

/// Align all multi-rate sensor streams inside an [`McapEpisode`] to `config.master_topic` using
/// linear-time `O(N_master + N_messages)` exact nanosecond `ASOF` hardware-clock synchronization.
pub fn sync_multi_sensor_episode(
    episode: &McapEpisode,
    config: &AsofSyncConfig,
) -> Result<SyncedEpisode> {
    if config.master_topic.is_empty() {
        return Err(DbError::InvalidArgument(
            "AsofSyncConfig.master_topic cannot be empty".into(),
        ));
    }

    // Group message indices by topic name and sort each stream by hardware clock timestamp
    let mut by_topic: BTreeMap<&str, Vec<(u64, usize)>> = BTreeMap::new();
    for (idx, msg) in episode.messages.iter().enumerate() {
        if let Some(ch) = episode.channels.get(&msg.channel_id) {
            let ts = if config.use_publish_time {
                msg.publish_time
            } else {
                msg.log_time
            };
            by_topic.entry(ch.topic.as_str()).or_default().push((ts, idx));
        }
    }

    for stream in by_topic.values_mut() {
        if !stream.windows(2).all(|w| w[0].0 <= w[1].0) {
            stream.sort_unstable_by_key(|&(ts, idx)| (ts, idx));
        }
    }

    let master_stream = by_topic.get(config.master_topic.as_str()).ok_or_else(|| {
        DbError::NotFound(format!(
            "master topic '{}' not found in MCAP episode",
            config.master_topic
        ))
    })?;

    let target_topics: Vec<String> = if config.sensor_topics.is_empty() {
        by_topic
            .keys()
            .filter(|&&t| t != config.master_topic.as_str())
            .map(|&t| t.to_string())
            .collect()
    } else {
        config
            .sensor_topics
            .iter()
            .filter(|t| t.as_str() != config.master_topic.as_str())
            .cloned()
            .collect()
    };

    // One monotonic cursor per sensor topic for O(N_master + N_messages) sweep
    let mut cursors: Vec<usize> = vec![0; target_topics.len()];
    let mut topic_matched: Vec<usize> = vec![0; target_topics.len()];
    let mut topic_missing: Vec<usize> = vec![0; target_topics.len()];
    let mut topic_skew_sum: Vec<u128> = vec![0; target_topics.len()];
    let mut topic_skew_max: Vec<u64> = vec![0; target_topics.len()];

    let mut frames = Vec::with_capacity(master_stream.len());
    let mut complete_frames = 0usize;
    // Share each message payload via Arc<[u8]> so slow sensors matched by many master frames never amplify memory
    let mut shared_payloads: Vec<Option<Arc<[u8]>>> = vec![None; episode.messages.len()];
    let get_shared_payload = |idx: usize, cache: &mut [Option<Arc<[u8]>>]| -> Arc<[u8]> {
        if let Some(ref arc) = cache[idx] {
            Arc::clone(arc)
        } else {
            let arc: Arc<[u8]> = Arc::from(episode.messages[idx].data.as_slice());
            cache[idx] = Some(Arc::clone(&arc));
            arc
        }
    };

    for &(m_ts, m_idx) in master_stream {
        let m_msg = &episode.messages[m_idx];
        let mut sensors = BTreeMap::new();
        let mut missing_topics = Vec::new();
        let mut frame_max_skew = 0u64;

        for (ti, topic) in target_topics.iter().enumerate() {
            let max_skew = config.skew_limit_for(topic);
            let Some(stream) = by_topic.get(topic.as_str()) else {
                missing_topics.push(topic.clone());
                topic_missing[ti] += 1;
                continue;
            };
            if stream.is_empty() {
                missing_topics.push(topic.clone());
                topic_missing[ti] += 1;
                continue;
            }

            // Advance cursor so cursor is the first index with stream[cursor].0 > m_ts
            let c = &mut cursors[ti];
            while *c < stream.len() && stream[*c].0 <= m_ts {
                *c += 1;
            }

            let backward_cand = if *c > 0 { Some(stream[*c - 1]) } else { None };
            let forward_cand = if *c < stream.len() {
                Some(stream[*c])
            } else {
                None
            };

            let chosen: Option<(u64, usize, i64, u64)> = match config.mode {
                AsofMode::Backward => backward_cand.and_then(|(s_ts, s_idx)| {
                    let abs_skew = m_ts.saturating_sub(s_ts);
                    if abs_skew <= max_skew {
                        let signed_skew = -i64::try_from(abs_skew).unwrap_or(i64::MAX);
                        Some((s_ts, s_idx, signed_skew, abs_skew))
                    } else {
                        None
                    }
                }),
                AsofMode::Nearest => {
                    let b = backward_cand
                        .map(|(ts, idx)| (ts, idx, m_ts.saturating_sub(ts), true))
                        .filter(|&(_, _, abs_skew, _)| abs_skew <= max_skew);
                    let f = forward_cand
                        .map(|(ts, idx)| (ts, idx, ts.saturating_sub(m_ts), false))
                        .filter(|&(_, _, abs_skew, _)| abs_skew <= max_skew);
                    let best = match (b, f) {
                        (Some(bv), Some(fv)) => {
                            if bv.2 <= fv.2 {
                                Some(bv)
                            } else {
                                Some(fv)
                            }
                        }
                        (Some(bv), None) => Some(bv),
                        (None, Some(fv)) => Some(fv),
                        (None, None) => None,
                    };
                    best.map(|(ts, idx, abs_skew, is_backward)| {
                        let signed_skew = if is_backward {
                            -i64::try_from(abs_skew).unwrap_or(i64::MAX)
                        } else {
                            i64::try_from(abs_skew).unwrap_or(i64::MAX)
                        };
                        (ts, idx, signed_skew, abs_skew)
                    })
                }
            };

            if let Some((s_ts, s_idx, signed_skew, abs_skew)) = chosen {
                let s_msg = &episode.messages[s_idx];
                sensors.insert(
                    topic.clone(),
                    SyncedSensorSample {
                        topic: topic.clone(),
                        channel_id: s_msg.channel_id,
                        sequence: s_msg.sequence,
                        timestamp_ns: s_ts,
                        skew_ns: signed_skew,
                        payload: get_shared_payload(s_idx, &mut shared_payloads),
                    },
                );
                topic_matched[ti] += 1;
                topic_skew_sum[ti] += abs_skew as u128;
                if abs_skew > topic_skew_max[ti] {
                    topic_skew_max[ti] = abs_skew;
                }
                if abs_skew > frame_max_skew {
                    frame_max_skew = abs_skew;
                }
            } else {
                missing_topics.push(topic.clone());
                topic_missing[ti] += 1;
            }
        }

        let is_complete = missing_topics.is_empty();
        if is_complete {
            complete_frames += 1;
        }
        if config.drop_incomplete_frames && !is_complete {
            continue;
        }

        frames.push(SyncedSensorFrame {
            frame_index: frames.len() as u32,
            master_topic: config.master_topic.clone(),
            master_timestamp_ns: m_ts,
            master_log_time_ns: m_msg.log_time,
            master_sequence: m_msg.sequence,
            master_payload: get_shared_payload(m_idx, &mut shared_payloads),
            sensors,
            missing_topics,
            max_abs_skew_ns: frame_max_skew,
        });
    }

    let mut per_topic = BTreeMap::new();
    for (ti, topic) in target_topics.into_iter().enumerate() {
        let matched = topic_matched[ti];
        let mean = if matched == 0 {
            0.0
        } else {
            (topic_skew_sum[ti] as f64) / (matched as f64)
        };
        per_topic.insert(
            topic,
            TopicSyncMetrics {
                matched_frames: matched,
                missing_frames: topic_missing[ti],
                mean_abs_skew_ns: mean,
                max_abs_skew_ns: topic_skew_max[ti],
            },
        );
    }

    let stats = AsofSyncStats {
        total_master_frames: master_stream.len(),
        emitted_frames: frames.len(),
        complete_frames,
        total_messages_scanned: episode.messages.len(),
        per_topic,
    };

    Ok(SyncedEpisode { frames, stats })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32_ieee_and_lz4_frame_roundtrip() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0);

        let payload = "ROS2 sensor_msgs/PointCloud2 frame payload ".repeat(400);
        let lz4_bytes = lz4_frame_compress(payload.as_bytes());
        assert_eq!(&lz4_bytes[..4], &LZ4_FRAME_MAGIC);
        assert!(lz4_bytes.len() < payload.len() / 5);
        let dec = lz4_frame_decompress_bounded(&lz4_bytes, payload.len()).unwrap();
        assert_eq!(dec, payload.as_bytes());
    }

    #[test]
    fn test_mcap_roundtrip_none_lz4_zstd() {
        for comp in [McapCompression::None, McapCompression::Lz4, McapCompression::Zstd] {
            let mut w = McapWriter::new(
                McapHeader::default(),
                McapWriteOptions {
                    compression: comp,
                    use_chunks: true,
                    chunk_target_bytes: 2048,
                },
            );
            let s1 = w.add_schema("sensor_msgs/msg/Imu", "ros2msg", b"float64[3] accel").unwrap();
            let c1 = w.add_channel(s1, "/imu/data", "cdr", BTreeMap::new()).unwrap();
            for i in 0..50u32 {
                w.write_message(&McapMessage {
                    channel_id: c1,
                    sequence: i,
                    log_time: 1_000_000_000 + (i as u64) * 1_000_000,
                    publish_time: 1_000_000_000 + (i as u64) * 1_000_000,
                    data: format!("imu_sample_{i:04}_payload_data_repeat_repeat").into_bytes(),
                })
                .unwrap();
            }
            let bytes = w.finish().unwrap();
            let ep = read_mcap(&bytes).unwrap();
            assert_eq!(ep.messages.len(), 50);
            assert_eq!(ep.statistics.as_ref().unwrap().message_count, 50);
            assert!(ep.chunks_read >= 1);
            assert_eq!(ep.topic_for_channel(c1), Some("/imu/data"));
        }
    }

    #[test]
    fn test_mcap_error_mapping_and_zstd_oom_text() {
        // Pin the std::io::Error Display text that zstd 0.14 produces for
        // ZSTD_error_memory_allocation (io::ErrorKind::OutOfMemory) alongside libzstd's
        // "Allocation error : not enough memory" suffix, so OOM stays a server fault (500).
        let oom_io = std::io::Error::from(std::io::ErrorKind::OutOfMemory);
        assert_eq!(oom_io.to_string(), "out of memory");

        for oom_msg in [
            format!("Zstd decoder init error: {oom_io}"),
            format!("Zstd decode error: {oom_io}"),
            "Zstd decoder init error: Allocation error : not enough memory".to_string(),
            "Zstd decode error: Allocation error : not enough memory".to_string(),
        ] {
            let mapped = map_mcap_read_error(DbError::Corruption(oom_msg.clone()));
            assert!(
                matches!(mapped, DbError::Corruption(ref s) if s == &oom_msg),
                "zstd OOM must stay Corruption (500), got: {mapped:?}"
            );
            assert_eq!(mapped.http_status(), 500);
        }

        // Client-controlled zstd decode errors (corrupt bytes or excessive window) become 400.
        let zstd_bad = zstd_decompress_bounded(b"not-a-zstd-frame", 1024).unwrap_err();
        assert!(matches!(zstd_bad, DbError::Corruption(ref s) if s.starts_with("Zstd decode error: ")));
        let mapped_bad = map_mcap_read_error(zstd_bad);
        assert!(matches!(mapped_bad, DbError::InvalidArgument(_)));
        assert_eq!(mapped_bad.http_status(), 400);

        let window_err = map_mcap_read_error(DbError::Corruption(
            "Zstd decode error: Frame requires too much memory for decoding".into(),
        ));
        assert!(matches!(window_err, DbError::InvalidArgument(_)));
        assert_eq!(window_err.http_status(), 400);

        // Unsupported compression names the invalid value while staying a client 400 (not 403).
        let comp_err = McapCompression::parse("permission denied").unwrap_err();
        let mapped_comp = map_mcap_read_error(comp_err);
        assert!(matches!(
            mapped_comp,
            DbError::InvalidArgument(ref s)
                if s == "MCAP unsupported chunk compression 'permission denied'"
                    && !crate::error::is_rights_refusal_text(s)
        ));
    }
}
