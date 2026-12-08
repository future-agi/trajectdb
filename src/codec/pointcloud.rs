//! **`PC01` Pure-Rust Lossless 3D LiDAR / Point-Cloud Codec & 3D Spatial Engine.**
//!
//! Designed for Tesla / Autonomous Driving, Embodied Robotics, and 3D Occupancy perception stacks:
//! - **100% Bit-Exact IEEE-754 Lossless Mode** (`encode_lidar_lossless` / `encode_xyz_lossless`):
//!   - Preserves EVERY IEEE-754 bit pattern (including `-0.0`, subnormals, and NaN payloads) and
//!     exact point ordering, verified via **SHA-256** on canonical raw point bytes + **CRC32C**.
//!   - Auto-selects between:
//!     1. **Grid-Quantized Scanline Predictor + Sparse Bit-Exact Residual Correction** for
//!        millimeter / sub-millimeter / binary-grid LiDAR sweeps (Velodyne, Ouster, Hesai, Tesla
//!        occupancy), achieving **`4×–12×` 100% bit-exact lossless compression**.
//!     2. **Continuous IEEE-754 Ordered-Integer 2nd-Order Per-Ring Predictor + 4-Plane Byte
//!        Shuffle + Zstd** for arbitrary continuous `f32` clouds (`4×+` lossless on smooth scans).
//! - **Quantized-Millimeter Octree / Morton-Z Mode** (`encode_quantized_mm` / `encode_xyz_quantized_mm`):
//!   - 63-bit 3D Morton Z-order (`interleave_bits_21`) spatial sorting + non-negative Morton-delta
//!     LEB128 varint + Zstd achieving **`8×–20×` compression** with strictly bounded `< 0.5 mm`
//!     error (at 1 mm resolution) or `< 0.05 mm` (at 0.1 mm resolution).
//! - **O(1) Header-Only Spatial Pruning** (`inspect_header`, `st_within_bbox`, `min_distance_to_bbox`,
//!   `distance_3d`, `filter_points_within_radius`): reads the 88-byte `PC01` header with zero
//!   decompression to prune point clouds against 3D AABBs and radius queries.

use sha2::{Digest, Sha256};

use crate::codec::compress::zstd_decompress_bounded;
use crate::codec::varint;
use crate::crypto::crc32c::{crc32c, crc32c_append};
use crate::error::{DbError, Result};

/// `PC01` point-cloud binary frame magic.
pub const PC01_MAGIC: &[u8; 4] = b"PC01";
/// `PC01` wire format version.
pub const PC01_VERSION: u8 = 1;
/// Fixed binary header size in bytes (88 bytes, 8-byte aligned).
pub const PC01_HEADER_LEN: usize = 88;
/// Strict DoS safety ceiling on points per sweep (`10,000,000` points).
pub const MAX_POINTS_PER_SWEEP: usize = 10_000_000;
/// Maximum uncompressed inner buffer size allowed during Zstd decompression.
const MAX_PC01_INNER_BYTES: usize = 256 * 1024 * 1024;

/// Header flag: input cloud contained at least one non-finite (`NaN`/`Inf`) coordinate.
pub const PC01_FLAG_HAS_NON_FINITE: u16 = 0x0001;
/// Header flag: points are stored in 3D Morton Z-order (quantized octree mode).
pub const PC01_FLAG_MORTON_SORTED: u16 = 0x0002;
/// Header flag: payload is Zstd-compressed (unset means raw inner stream).
pub const PC01_FLAG_ZSTD: u16 = 0x0004;

const SUB_GRID_RESIDUAL: u8 = 1;
const SUB_FLOAT_PRED_SHUFFLE: u8 = 2;
const SUB_MORTON_OCTREE_QUANT: u8 = 3;
const SUB_UNSHIFTED_QUANT: u8 = 4;
const SUB_MORTON_XYZ_DELTA_QUANT: u8 = 5;
const SUB_SCANLINE_QUANT: u8 = 6;

/// Wire encoding mode stored in the `PC01` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PointCloudMode {
    /// 100% bit-exact lossless structured `LidarPoint` cloud (exact order & IEEE-754 bits).
    BitExactLidar = 0,
    /// 100% bit-exact lossless `[f32; 3]` XYZ point cloud (exact order & IEEE-754 bits).
    BitExactXyz = 1,
    /// Millimeter / sub-millimeter quantized Morton-Z Octree `LidarPoint` cloud.
    QuantizedMmLidar = 2,
    /// Millimeter / sub-millimeter quantized Morton-Z Octree `[f32; 3]` XYZ cloud.
    QuantizedMmXyz = 3,
}

impl PointCloudMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::BitExactLidar),
            1 => Some(Self::BitExactXyz),
            2 => Some(Self::QuantizedMmLidar),
            3 => Some(Self::QuantizedMmXyz),
            _ => None,
        }
    }
}

/// Structured 3D LiDAR point (Velodyne / Ouster / Hesai / Tesla Occupancy compatible).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LidarPoint {
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub intensity: u16,
    pub ring: u8,
    pub timestamp_offset_us: u32,
}

impl LidarPoint {
    /// Serialized raw byte width per structured point (`4 + 4 + 4 + 2 + 1 + 4 = 19` bytes).
    pub const RAW_BYTES: usize = 19;

    /// Exact bitwise equality across all fields including `-0.0` and NaN bit payloads.
    #[inline]
    pub fn bit_eq(&self, other: &Self) -> bool {
        self.x.to_bits() == other.x.to_bits()
            && self.y.to_bits() == other.y.to_bits()
            && self.z.to_bits() == other.z.to_bits()
            && self.intensity == other.intensity
            && self.ring == other.ring
            && self.timestamp_offset_us == other.timestamp_offset_us
    }
}

/// Fixed 88-byte `PC01` header enabling `O(1)` spatial pruning without decompression.
#[derive(Debug, Clone, PartialEq)]
pub struct PointCloudHeader {
    pub version: u8,
    pub mode: PointCloudMode,
    pub flags: u16,
    pub point_count: u32,
    /// Quantization step in millimeters (`0.0` for pure continuous bit-exact; e.g. `1.0` or `0.1`
    /// for quantized-mm octree mode or detected grid step).
    pub quant_step_mm: f32,
    /// Axis-aligned bounding box minimum over all finite points (`[0.0; 3]` if none).
    pub min_xyz: [f32; 3],
    /// Axis-aligned bounding box maximum over all finite points (`[0.0; 3]` if none).
    pub max_xyz: [f32; 3],
    /// Centroid over all finite points (`[0.0; 3]` if none).
    pub centroid: [f32; 3],
    /// CRC32C checksum covering header bytes `[0..52]` and `[56..88]` plus the compressed payload bytes.
    pub crc32c: u32,
    /// SHA-256 digest of the canonical raw IEEE-754 little-endian point byte stream.
    pub raw_sha256: [u8; 32],
}

impl PointCloudHeader {
    /// Serialize header to exactly [`PC01_HEADER_LEN`] (88) bytes.
    pub fn to_bytes(&self) -> [u8; PC01_HEADER_LEN] {
        let mut out = [0u8; PC01_HEADER_LEN];
        out[0..4].copy_from_slice(PC01_MAGIC);
        out[4] = self.version;
        out[5] = self.mode as u8;
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.point_count.to_le_bytes());
        out[12..16].copy_from_slice(&self.quant_step_mm.to_bits().to_le_bytes());
        for i in 0..3 {
            out[16 + i * 4..20 + i * 4].copy_from_slice(&self.min_xyz[i].to_bits().to_le_bytes());
            out[28 + i * 4..32 + i * 4].copy_from_slice(&self.max_xyz[i].to_bits().to_le_bytes());
            out[40 + i * 4..44 + i * 4].copy_from_slice(&self.centroid[i].to_bits().to_le_bytes());
        }
        out[52..56].copy_from_slice(&self.crc32c.to_le_bytes());
        out[56..88].copy_from_slice(&self.raw_sha256);
        out
    }

    /// Parse the 88-byte `PC01` header in `O(1)` without decompressing the payload.
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() < PC01_HEADER_LEN {
            return Err(DbError::Codec(format!(
                "PC01 buffer truncated: {} bytes < {} header bytes",
                buf.len(),
                PC01_HEADER_LEN
            )));
        }
        if &buf[0..4] != PC01_MAGIC {
            return Err(DbError::Codec("invalid PC01 magic bytes".into()));
        }
        let version = buf[4];
        if version != PC01_VERSION {
            return Err(DbError::Codec(format!(
                "unsupported PC01 version {version} (expected {PC01_VERSION})"
            )));
        }
        let mode = PointCloudMode::from_u8(buf[5])
            .ok_or_else(|| DbError::Codec(format!("unknown PC01 mode {}", buf[5])))?;
        let flags = u16::from_le_bytes([buf[6], buf[7]]);
        if (flags & !(PC01_FLAG_HAS_NON_FINITE | PC01_FLAG_MORTON_SORTED | PC01_FLAG_ZSTD)) != 0 {
            return Err(DbError::Codec(format!("unknown PC01 flags {flags:#06x}")));
        }
        let point_count = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        if u64::from(point_count) > MAX_POINTS_PER_SWEEP as u64 {
            return Err(DbError::Codec(format!(
                "PC01 point_count {point_count} exceeds safety cap {MAX_POINTS_PER_SWEEP}"
            )));
        }
        let quant_step_mm =
            f32::from_bits(u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]));
        if !quant_step_mm.is_finite() || quant_step_mm < 0.0 {
            return Err(DbError::Codec(format!(
                "PC01 header has invalid quant_step_mm {quant_step_mm}"
            )));
        }
        let mut min_xyz = [0.0f32; 3];
        let mut max_xyz = [0.0f32; 3];
        let mut centroid = [0.0f32; 3];
        for i in 0..3 {
            let off_min = 16 + i * 4;
            let off_max = 28 + i * 4;
            let off_cen = 40 + i * 4;
            min_xyz[i] = f32::from_bits(u32::from_le_bytes([
                buf[off_min],
                buf[off_min + 1],
                buf[off_min + 2],
                buf[off_min + 3],
            ]));
            max_xyz[i] = f32::from_bits(u32::from_le_bytes([
                buf[off_max],
                buf[off_max + 1],
                buf[off_max + 2],
                buf[off_max + 3],
            ]));
            centroid[i] = f32::from_bits(u32::from_le_bytes([
                buf[off_cen],
                buf[off_cen + 1],
                buf[off_cen + 2],
                buf[off_cen + 3],
            ]));
            if !min_xyz[i].is_finite() || !max_xyz[i].is_finite() || !centroid[i].is_finite() {
                return Err(DbError::Codec(format!(
                    "PC01 header contains non-finite AABB or centroid on axis {i}"
                )));
            }
            if min_xyz[i] > max_xyz[i] {
                return Err(DbError::Codec(format!(
                    "PC01 header has inverted AABB on axis {i}: min {} > max {}",
                    min_xyz[i], max_xyz[i]
                )));
            }
        }
        let stored_crc = u32::from_le_bytes([buf[52], buf[53], buf[54], buf[55]]);
        let mut raw_sha256 = [0u8; 32];
        raw_sha256.copy_from_slice(&buf[56..88]);

        Ok(Self {
            version,
            mode,
            flags,
            point_count,
            quant_step_mm,
            min_xyz,
            max_xyz,
            centroid,
            crc32c: stored_crc,
            raw_sha256,
        })
    }
}

/// Inspect a `PC01` frame's 88-byte header in `O(1)` without decompressing the point cloud.
#[inline]
pub fn inspect_header(encoded: &[u8]) -> Result<PointCloudHeader> {
    PointCloudHeader::from_bytes(encoded)
}

// ============================================================================
// 1. 3D Morton Z-Order (63-bit, 21 bits per axis)
// ============================================================================

#[inline(always)]
fn split_by_3_u21(a: u32) -> u64 {
    let mut x = (a & 0x001F_FFFF) as u64;
    x = (x | (x << 32)) & 0x001F_0000_0000_FFFF;
    x = (x | (x << 16)) & 0x001F_0000_FF00_00FF;
    x = (x | (x << 8)) & 0x100F_00F0_0F00_F00F;
    x = (x | (x << 4)) & 0x10C3_0C30_C30C_30C3;
    x = (x | (x << 2)) & 0x1249_2492_4924_9249;
    x
}

#[inline(always)]
fn compact_by_3_u21(m: u64) -> u32 {
    let mut x = m & 0x1249_2492_4924_9249;
    x = (x | (x >> 2)) & 0x10C3_0C30_C30C_30C3;
    x = (x | (x >> 4)) & 0x100F_00F0_0F00_F00F;
    x = (x | (x >> 8)) & 0x001F_0000_FF00_00FF;
    x = (x | (x >> 16)) & 0x001F_0000_0000_FFFF;
    x = (x | (x >> 32)) & 0x0000_0000_001F_FFFF;
    x as u32
}

/// Interleave three 21-bit unsigned integers `(x, y, z)` into a 63-bit 3D Morton Z-order code.
#[inline]
pub fn interleave_bits_21(x: u32, y: u32, z: u32) -> u64 {
    split_by_3_u21(x) | (split_by_3_u21(y) << 1) | (split_by_3_u21(z) << 2)
}

/// Deinterleave a 63-bit 3D Morton Z-order code back into `(x, y, z)` (21-bit unsigned integers).
#[inline]
pub fn deinterleave_bits_21(morton: u64) -> (u32, u32, u32) {
    (
        compact_by_3_u21(morton),
        compact_by_3_u21(morton >> 1),
        compact_by_3_u21(morton >> 2),
    )
}

// ============================================================================
// 2. Canonical SHA-256 & AABB Computation (NaN/Inf Safe)
// ============================================================================

/// Compute the canonical SHA-256 digest of a slice of `LidarPoint` raw IEEE-754 bit patterns.
pub fn sha256_lidar_points(points: &[LidarPoint]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; LidarPoint::RAW_BYTES * 64];
    for chunk in points.chunks(64) {
        let mut off = 0usize;
        for p in chunk {
            buf[off..off + 4].copy_from_slice(&p.x.to_bits().to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&p.y.to_bits().to_le_bytes());
            buf[off + 8..off + 12].copy_from_slice(&p.z.to_bits().to_le_bytes());
            buf[off + 12..off + 14].copy_from_slice(&p.intensity.to_le_bytes());
            buf[off + 14] = p.ring;
            buf[off + 15..off + 19].copy_from_slice(&p.timestamp_offset_us.to_le_bytes());
            off += LidarPoint::RAW_BYTES;
        }
        hasher.update(&buf[..off]);
    }
    hasher.finalize().into()
}

/// Compute the canonical SHA-256 digest of a slice of `[f32; 3]` raw IEEE-754 bit patterns.
pub fn sha256_xyz_points(points: &[[f32; 3]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 12 * 64];
    for chunk in points.chunks(64) {
        let mut off = 0usize;
        for p in chunk {
            buf[off..off + 4].copy_from_slice(&p[0].to_bits().to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&p[1].to_bits().to_le_bytes());
            buf[off + 8..off + 12].copy_from_slice(&p[2].to_bits().to_le_bytes());
            off += 12;
        }
        hasher.update(&buf[..off]);
    }
    hasher.finalize().into()
}

fn compute_aabb_and_centroid<I>(coords: I) -> ([f32; 3], [f32; 3], [f32; 3], bool)
where
    I: IntoIterator<Item = [f32; 3]>,
{
    let mut min_xyz = [f32::INFINITY; 3];
    let mut max_xyz = [f32::NEG_INFINITY; 3];
    let mut sum = [0.0f64; 3];
    let mut finite_count = 0u64;
    let mut has_non_finite = false;

    for [x, y, z] in coords {
        if x.is_finite() && y.is_finite() && z.is_finite() {
            if x < min_xyz[0] {
                min_xyz[0] = x;
            }
            if y < min_xyz[1] {
                min_xyz[1] = y;
            }
            if z < min_xyz[2] {
                min_xyz[2] = z;
            }
            if x > max_xyz[0] {
                max_xyz[0] = x;
            }
            if y > max_xyz[1] {
                max_xyz[1] = y;
            }
            if z > max_xyz[2] {
                max_xyz[2] = z;
            }
            sum[0] += x as f64;
            sum[1] += y as f64;
            sum[2] += z as f64;
            finite_count += 1;
        } else {
            has_non_finite = true;
        }
    }

    if finite_count == 0 {
        return ([0.0; 3], [0.0; 3], [0.0; 3], has_non_finite);
    }

    let inv = 1.0 / (finite_count as f64);
    let centroid = [
        ((sum[0] * inv).clamp(min_xyz[0] as f64, max_xyz[0] as f64)) as f32,
        ((sum[1] * inv).clamp(min_xyz[1] as f64, max_xyz[1] as f64)) as f32,
        ((sum[2] * inv).clamp(min_xyz[2] as f64, max_xyz[2] as f64)) as f32,
    ];
    (min_xyz, max_xyz, centroid, has_non_finite)
}

// ============================================================================
// 3. Bit-Exact Bijective Helpers & Grid Auto-Detection
// ============================================================================

#[inline(always)]
fn f32_bits_to_ordered(bits: u32) -> u32 {
    if (bits & 0x8000_0000) != 0 {
        !bits
    } else {
        bits ^ 0x8000_0000
    }
}

#[inline(always)]
fn ordered_to_f32_bits(ord: u32) -> u32 {
    if (ord & 0x8000_0000) != 0 {
        ord ^ 0x8000_0000
    } else {
        !ord
    }
}

#[inline(always)]
fn zigzag_i32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

#[inline(always)]
fn unzigzag_i32(u: u32) -> i32 {
    ((u >> 1) as i32) ^ (-((u & 1) as i32))
}

#[inline(always)]
fn zigzag_i16(v: i16) -> u16 {
    ((v << 1) ^ (v >> 15)) as u16
}

#[inline(always)]
fn unzigzag_i16(u: u16) -> i16 {
    ((u >> 1) as i16) ^ (-((u & 1) as i16))
}

#[derive(Clone, Copy)]
struct GridSpec {
    id: u8,
    scale: f32,
    step_mm: f32,
    formula: u8, // 0: (q as f32)/scale, 1: (q as f32)*(1.0/scale), 2: ((q as f64)/(scale as f64)) as f32
}

const GRID_SPECS: [GridSpec; 9] = [
    GridSpec { id: 0, scale: 1000.0, step_mm: 1.0, formula: 0 },
    GridSpec { id: 1, scale: 1000.0, step_mm: 1.0, formula: 1 },
    GridSpec { id: 2, scale: 1000.0, step_mm: 1.0, formula: 2 },
    GridSpec { id: 3, scale: 10_000.0, step_mm: 0.1, formula: 0 },
    GridSpec { id: 4, scale: 10_000.0, step_mm: 0.1, formula: 1 },
    GridSpec { id: 5, scale: 1024.0, step_mm: 0.976_562_5, formula: 1 },
    GridSpec { id: 6, scale: 256.0, step_mm: 3.906_25, formula: 1 },
    GridSpec { id: 7, scale: 100.0, step_mm: 10.0, formula: 0 },
    GridSpec { id: 8, scale: 100.0, step_mm: 10.0, formula: 1 },
];

#[inline(always)]
fn reconstruct_grid_f32(spec: GridSpec, q: i32) -> f32 {
    match spec.formula {
        0 => (q as f32) / spec.scale,
        1 => (q as f32) * (1.0_f32 / spec.scale),
        _ => ((q as f64) / (spec.scale as f64)) as f32,
    }
}

#[inline(always)]
fn quantize_to_grid(val: f32, scale: f32) -> Option<i32> {
    if !val.is_finite() {
        return None;
    }
    let scaled = (val as f64) * (scale as f64);
    if !scaled.is_finite() || scaled.abs() > 1_000_000_000.0 {
        return None;
    }
    Some(scaled.round() as i32)
}

fn detect_exact_grid<F>(n: usize, get_xyz: F) -> Option<GridSpec>
where
    F: Fn(usize) -> [f32; 3],
{
    if n == 0 {
        return None;
    }
    let sample_n = n.min(256);
    let step = (n / sample_n).max(1);
    let mut best_spec: Option<GridSpec> = None;
    let mut best_hits = 0usize;
    let mut total_coords = 0usize;

    let mut samples = Vec::with_capacity(sample_n);
    let mut idx = 0usize;
    while idx < n && samples.len() < sample_n {
        let p = get_xyz(idx);
        samples.push(p);
        total_coords += 3;
        idx += step;
    }

    for &spec in &GRID_SPECS {
        let mut hits = 0usize;
        for &[x, y, z] in &samples {
            for c in [x, y, z] {
                if let Some(q) = quantize_to_grid(c, spec.scale)
                    && reconstruct_grid_f32(spec, q).to_bits() == c.to_bits()
                {
                    hits += 1;
                }
            }
        }
        if hits > best_hits {
            best_hits = hits;
            best_spec = Some(spec);
            if hits == total_coords {
                break;
            }
        }
    }

    // Use Grid+Residual strategy when >= 75% of sampled coordinates match bit-exactly
    if total_coords > 0 && best_hits * 4 >= total_coords * 3 {
        best_spec
    } else {
        None
    }
}

fn encode_u32_4plane_shuffle(vals: &[u32], out: &mut Vec<u8>) {
    let n = vals.len();
    out.reserve(n * 4);
    for shift in [24u32, 16, 8, 0] {
        for &v in vals {
            out.push((v >> shift) as u8);
        }
    }
}

fn decode_u32_4plane_shuffle(src: &[u8], pos: &mut usize, n: usize) -> Result<Vec<u32>> {
    let total = n
        .checked_mul(4)
        .ok_or_else(|| DbError::Codec("PC01 4-plane length overflow".into()))?;
    let end = pos
        .checked_add(total)
        .ok_or_else(|| DbError::Codec("PC01 4-plane offset overflow".into()))?;
    if end > src.len() {
        return Err(DbError::Codec("PC01 truncated 4-plane coordinate stream".into()));
    }
    let p3 = &src[*pos..*pos + n];
    let p2 = &src[*pos + n..*pos + 2 * n];
    let p1 = &src[*pos + 2 * n..*pos + 3 * n];
    let p0 = &src[*pos + 3 * n..end];
    *pos = end;

    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let v = ((p3[i] as u32) << 24)
            | ((p2[i] as u32) << 16)
            | ((p1[i] as u32) << 8)
            | (p0[i] as u32);
        out.push(v);
    }
    Ok(out)
}

#[inline]
fn read_u32_le(src: &[u8], pos: &mut usize) -> Result<u32> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| DbError::Codec("PC01 offset overflow".into()))?;
    if end > src.len() {
        return Err(DbError::Codec("PC01 unexpected EOF reading u32".into()));
    }
    let v = u32::from_le_bytes([src[*pos], src[*pos + 1], src[*pos + 2], src[*pos + 3]]);
    *pos = end;
    Ok(v)
}

#[inline]
fn read_u8(src: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= src.len() {
        return Err(DbError::Codec("PC01 unexpected EOF reading u8".into()));
    }
    let v = src[*pos];
    *pos += 1;
    Ok(v)
}

#[inline]
fn compute_pc01_frame_crc(hdr_bytes: &[u8; PC01_HEADER_LEN], payload: &[u8]) -> u32 {
    let c = crc32c(&hdr_bytes[0..52]);
    let c = crc32c_append(c, &hdr_bytes[56..88]);
    crc32c_append(c, payload)
}

#[inline]
fn max_pc01_inner_bytes_for(point_count: usize) -> usize {
    point_count
        .saturating_mul(48)
        .saturating_add(4096)
        .min(MAX_PC01_INNER_BYTES)
}

#[allow(clippy::too_many_arguments)]
fn wrap_pc01_frame(
    mode: PointCloudMode,
    mut flags: u16,
    point_count: usize,
    quant_step_mm: f32,
    min_xyz: [f32; 3],
    max_xyz: [f32; 3],
    centroid: [f32; 3],
    raw_sha256: [u8; 32],
    inner: &[u8],
) -> Result<Vec<u8>> {
    let max_inner = max_pc01_inner_bytes_for(point_count);
    if inner.len() > MAX_PC01_INNER_BYTES || inner.len() > max_inner {
        return Err(DbError::PayloadTooLarge(format!(
            "PC01 encoded inner payload {} bytes exceeds maximum decodable limit {max_inner} bytes for {point_count} points",
            inner.len()
        )));
    }

    let payload = if inner.len() >= 32 {
        match zstd::bulk::compress(inner, 3) {
            Ok(z) if z.len() < inner.len() => {
                flags |= PC01_FLAG_ZSTD;
                z
            }
            _ => inner.to_vec(),
        }
    } else {
        inner.to_vec()
    };

    let hdr = PointCloudHeader {
        version: PC01_VERSION,
        mode,
        flags,
        point_count: point_count as u32,
        quant_step_mm,
        min_xyz,
        max_xyz,
        centroid,
        crc32c: 0,
        raw_sha256,
    };
    let mut hdr_bytes = hdr.to_bytes();
    let frame_crc = compute_pc01_frame_crc(&hdr_bytes, &payload);
    hdr_bytes[52..56].copy_from_slice(&frame_crc.to_le_bytes());

    let mut out = Vec::with_capacity(PC01_HEADER_LEN + payload.len());
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(&payload);
    Ok(out)
}

fn unwrap_pc01_payload(encoded: &[u8], expected_mode: PointCloudMode) -> Result<(PointCloudHeader, Vec<u8>)> {
    let hdr = inspect_header(encoded)?;
    if hdr.mode != expected_mode {
        return Err(DbError::Codec(format!(
            "PC01 mode mismatch: frame has {:?}, decoder expected {:?}",
            hdr.mode, expected_mode
        )));
    }
    let hdr_bytes: &[u8; PC01_HEADER_LEN] = encoded[..PC01_HEADER_LEN]
        .try_into()
        .map_err(|_| DbError::Codec("PC01 header slice length mismatch".into()))?;
    let payload = &encoded[PC01_HEADER_LEN..];
    let actual_crc = compute_pc01_frame_crc(hdr_bytes, payload);
    if actual_crc != hdr.crc32c {
        return Err(DbError::Corruption(format!(
            "PC01 CRC32C mismatch: expected {:#010x}, got {actual_crc:#010x}",
            hdr.crc32c
        )));
    }
    let n = hdr.point_count as usize;
    // Generous yet strictly bounded decompression cap proportional to point_count
    // (48 B/pt strictly covers worst-case SUB_UNSHIFTED_QUANT + aux streams)
    let max_inner = max_pc01_inner_bytes_for(n);
    let inner = if (hdr.flags & PC01_FLAG_ZSTD) != 0 {
        zstd_decompress_bounded(payload, max_inner)?
    } else {
        if payload.len() > max_inner {
            return Err(DbError::Codec("PC01 raw payload exceeds safety limit".into()));
        }
        payload.to_vec()
    };
    Ok((hdr, inner))
}

fn verify_bit_exact_aabb<I>(hdr: &PointCloudHeader, coords: I) -> Result<()>
where
    I: IntoIterator<Item = [f32; 3]>,
{
    let (dec_min, dec_max, _, has_non_finite) = compute_aabb_and_centroid(coords);
    let flag_non_finite = (hdr.flags & PC01_FLAG_HAS_NON_FINITE) != 0;
    if flag_non_finite != has_non_finite {
        return Err(DbError::Corruption(
            "PC01 header HAS_NON_FINITE flag disagrees with decoded coordinates".into(),
        ));
    }
    for a in 0..3 {
        if dec_min[a].to_bits() != hdr.min_xyz[a].to_bits()
            || dec_max[a].to_bits() != hdr.max_xyz[a].to_bits()
        {
            return Err(DbError::Corruption(format!(
                "PC01 header AABB mismatch on axis {a}: header=[{}, {}], decoded=[{}, {}]",
                hdr.min_xyz[a], hdr.max_xyz[a], dec_min[a], dec_max[a]
            )));
        }
    }
    Ok(())
}

fn verify_quantized_aabb<I>(hdr: &PointCloudHeader, coords: I, step_m: f64) -> Result<()>
where
    I: IntoIterator<Item = [f32; 3]>,
{
    let (dec_min, dec_max, _, has_non_finite) = compute_aabb_and_centroid(coords);
    if has_non_finite {
        return Err(DbError::Corruption(
            "PC01 quantized cloud decoded non-finite coordinate".into(),
        ));
    }
    if hdr.point_count == 0 {
        if hdr.min_xyz != [0.0; 3] || hdr.max_xyz != [0.0; 3] {
            return Err(DbError::Corruption(
                "PC01 empty quantized cloud has non-zero header AABB".into(),
            ));
        }
        return Ok(());
    }
    for a in 0..3 {
        if dec_min[a] != hdr.min_xyz[a] {
            return Err(DbError::Corruption(format!(
                "PC01 quantized header min_xyz mismatch on axis {a}: header={}, decoded={}",
                hdr.min_xyz[a], dec_min[a]
            )));
        }
        let max_diff = (hdr.max_xyz[a] as f64) - (dec_max[a] as f64);
        let tol = step_m + (dec_max[a].abs() as f64) * 1e-6 + 1e-6;
        if !max_diff.is_finite() || max_diff < 0.0 || max_diff > tol {
            return Err(DbError::Corruption(format!(
                "PC01 quantized header max_xyz mismatch on axis {a}: header={}, decoded={}",
                hdr.max_xyz[a], dec_max[a]
            )));
        }
    }
    Ok(())
}

// ============================================================================
// 4. Bit-Exact Lossless Encoding / Decoding (LidarPoint & XYZ)
// ============================================================================

fn encode_lidar_aux_streams(points: &[LidarPoint], out: &mut Vec<u8>) {
    let n = points.len();
    // 1. Ring stream (1 byte per point, extremely Zstd-compressible)
    out.reserve(n);
    for p in points {
        out.push(p.ring);
    }

    // 2. Intensity stream: per-ring 1st-order delta + zigzag varint
    let mut prev_int = [0u16; 256];
    let mut seen_int = [false; 256];
    for p in points {
        let r = p.ring as usize;
        let pred = if seen_int[r] { prev_int[r] } else { 0 };
        let di = p.intensity.wrapping_sub(pred) as i16;
        prev_int[r] = p.intensity;
        seen_int[r] = true;
        varint::encode_u64(zigzag_i16(di) as u64, out);
    }

    // 3. Timestamp offset stream: per-ring 2nd-order delta + zigzag varint
    let mut ts1 = [0u32; 256];
    let mut ts2 = [0u32; 256];
    let mut ts_seen = [0u8; 256];
    for p in points {
        let r = p.ring as usize;
        let pred = match ts_seen[r] {
            0 => 0u32,
            1 => ts1[r],
            _ => ts1[r].wrapping_mul(2).wrapping_sub(ts2[r]),
        };
        let dt = p.timestamp_offset_us.wrapping_sub(pred) as i32;
        ts2[r] = ts1[r];
        ts1[r] = p.timestamp_offset_us;
        ts_seen[r] = ts_seen[r].saturating_add(1);
        varint::encode_u64(zigzag_i32(dt) as u64, out);
    }
}

fn decode_lidar_aux_streams(
    inner: &[u8],
    pos: &mut usize,
    n: usize,
) -> Result<(Vec<u8>, Vec<u16>, Vec<u32>)> {
    let rings_end = pos
        .checked_add(n)
        .ok_or_else(|| DbError::Codec("PC01 ring slice overflow".into()))?;
    if rings_end > inner.len() {
        return Err(DbError::Codec("PC01 truncated ring stream".into()));
    }
    let rings = inner[*pos..rings_end].to_vec();
    *pos = rings_end;

    let rem_int = inner.len().saturating_sub(*pos);
    if rem_int < n {
        return Err(DbError::Codec("PC01 truncated intensity stream".into()));
    }
    let mut intensities = Vec::with_capacity(n.min(4096).min(rem_int));
    let mut prev_int = [0u16; 256];
    let mut seen_int = [false; 256];
    for &ring in &rings {
        let r = ring as usize;
        let zz = varint::decode_u64(inner, pos)?;
        if zz > u16::MAX as u64 {
            return Err(DbError::Codec("PC01 intensity delta out of u16 range".into()));
        }
        let di = unzigzag_i16(zz as u16) as u16;
        let pred = if seen_int[r] { prev_int[r] } else { 0 };
        let val = pred.wrapping_add(di);
        prev_int[r] = val;
        seen_int[r] = true;
        intensities.push(val);
    }

    let rem_ts = inner.len().saturating_sub(*pos);
    if rem_ts < n {
        return Err(DbError::Codec("PC01 truncated timestamp stream".into()));
    }
    let mut timestamps = Vec::with_capacity(n.min(4096).min(rem_ts));
    let mut ts1 = [0u32; 256];
    let mut ts2 = [0u32; 256];
    let mut ts_seen = [0u8; 256];
    for &ring in &rings {
        let r = ring as usize;
        let zz = varint::decode_u64(inner, pos)?;
        if zz > u32::MAX as u64 {
            return Err(DbError::Codec("PC01 timestamp delta out of u32 range".into()));
        }
        let dt = unzigzag_i32(zz as u32) as u32;
        let pred = match ts_seen[r] {
            0 => 0u32,
            1 => ts1[r],
            _ => ts1[r].wrapping_mul(2).wrapping_sub(ts2[r]),
        };
        let val = pred.wrapping_add(dt);
        ts2[r] = ts1[r];
        ts1[r] = val;
        ts_seen[r] = ts_seen[r].saturating_add(1);
        timestamps.push(val);
    }

    Ok((rings, intensities, timestamps))
}

fn encode_coords_bit_exact<F, G>(
    n: usize,
    get_xyz: F,
    get_ring: G,
    out: &mut Vec<u8>,
) -> f32
where
    F: Fn(usize) -> [f32; 3],
    G: Fn(usize) -> u8,
{
    if let Some(spec) = detect_exact_grid(n, &get_xyz) {
        let mut p1 = [[0i32; 3]; 256];
        let mut p2 = [[0i32; 3]; 256];
        let mut seen = [0u8; 256];

        let mut x_stream = Vec::with_capacity(n.min(4096) * 2);
        let mut y_stream = Vec::with_capacity(n.min(4096) * 2);
        let mut z_stream = Vec::with_capacity(n.min(4096) * 2);
        let mut exceptions: Vec<(u32, u8, u32)> = Vec::new();
        let max_exceptions = n / 2;
        let mut too_many_exceptions = false;

        'grid_loop: for i in 0..n {
            let r = get_ring(i) as usize;
            let xyz = get_xyz(i);
            let s = seen[r];
            for axis in 0..3 {
                let c = xyz[axis];
                let q = match quantize_to_grid(c, spec.scale) {
                    Some(qv) => qv,
                    None => p1[r][axis],
                };
                let pred = match s {
                    0 => 0i32,
                    1 => p1[r][axis],
                    _ => p1[r][axis].wrapping_mul(2).wrapping_sub(p2[r][axis]),
                };
                let dq = q.wrapping_sub(pred);
                let zz = zigzag_i32(dq) as u64;
                match axis {
                    0 => varint::encode_u64(zz, &mut x_stream),
                    1 => varint::encode_u64(zz, &mut y_stream),
                    _ => varint::encode_u64(zz, &mut z_stream),
                }
                let recon_bits = reconstruct_grid_f32(spec, q).to_bits();
                if recon_bits != c.to_bits() {
                    exceptions.push((i as u32, axis as u8, c.to_bits()));
                    if exceptions.len() > max_exceptions {
                        too_many_exceptions = true;
                        break 'grid_loop;
                    }
                }
                p2[r][axis] = p1[r][axis];
                p1[r][axis] = q;
            }
            seen[r] = s.saturating_add(1);
        }

        if !too_many_exceptions {
            let mut grid_buf = Vec::with_capacity(
                32 + x_stream.len() + y_stream.len() + z_stream.len() + exceptions.len() * 6,
            );
            grid_buf.push(SUB_GRID_RESIDUAL);
            grid_buf.push(spec.id);
            varint::encode_u64(x_stream.len() as u64, &mut grid_buf);
            grid_buf.extend_from_slice(&x_stream);
            varint::encode_u64(y_stream.len() as u64, &mut grid_buf);
            grid_buf.extend_from_slice(&y_stream);
            varint::encode_u64(z_stream.len() as u64, &mut grid_buf);
            grid_buf.extend_from_slice(&z_stream);

            varint::encode_u64(exceptions.len() as u64, &mut grid_buf);
            let mut prev_idx = 0u32;
            for (idx, axis, bits) in exceptions {
                varint::encode_u64((idx - prev_idx) as u64, &mut grid_buf);
                prev_idx = idx;
                grid_buf.push(axis);
                grid_buf.extend_from_slice(&bits.to_le_bytes());
            }

            let shuffle_size = 1usize.saturating_add(n.saturating_mul(12));
            if grid_buf.len() <= shuffle_size {
                out.extend_from_slice(&grid_buf);
                return spec.step_mm;
            }
        }
    }
    {
        out.push(SUB_FLOAT_PRED_SHUFFLE);

        let mut p1 = [[0.0f32; 3]; 256];
        let mut p2 = [[0.0f32; 3]; 256];
        let mut seen = [0u8; 256];

        let mut dx = Vec::with_capacity(n);
        let mut dy = Vec::with_capacity(n);
        let mut dz = Vec::with_capacity(n);

        for i in 0..n {
            let r = get_ring(i) as usize;
            let xyz = get_xyz(i);
            let s = seen[r];
            for axis in 0..3 {
                let c = xyz[axis];
                let pred = predict_float_2nd(s, p1[r][axis], p2[r][axis]);
                let ord_c = f32_bits_to_ordered(c.to_bits());
                let ord_p = f32_bits_to_ordered(pred.to_bits());
                let delta = ord_c.wrapping_sub(ord_p) as i32;
                let zz = zigzag_i32(delta);
                match axis {
                    0 => dx.push(zz),
                    1 => dy.push(zz),
                    _ => dz.push(zz),
                }
                p2[r][axis] = p1[r][axis];
                p1[r][axis] = c;
            }
            seen[r] = s.saturating_add(1);
        }

        encode_u32_4plane_shuffle(&dx, out);
        encode_u32_4plane_shuffle(&dy, out);
        encode_u32_4plane_shuffle(&dz, out);
        0.0
    }
}

#[inline(always)]
fn predict_float_2nd(seen: u8, prev1: f32, prev2: f32) -> f32 {
    if seen >= 2 && prev1.is_finite() && prev2.is_finite() {
        let p = 2.0_f32 * prev1 - prev2;
        if p.is_finite() {
            p
        } else {
            prev1
        }
    } else if seen >= 1 && prev1.is_finite() {
        prev1
    } else {
        0.0_f32
    }
}

fn decode_coords_bit_exact(
    inner: &[u8],
    pos: &mut usize,
    n: usize,
    rings: Option<&[u8]>,
) -> Result<Vec<[f32; 3]>> {
    let sub = read_u8(inner, pos)?;
    match sub {
        SUB_GRID_RESIDUAL => {
            let grid_id = read_u8(inner, pos)?;
            let spec = *GRID_SPECS
                .get(grid_id as usize)
                .ok_or_else(|| DbError::Codec(format!("PC01 invalid grid_id {grid_id}")))?;

            let mut streams: [&[u8]; 3] = [&[], &[], &[]];
            for stream in &mut streams {
                let len = usize::try_from(varint::decode_u64(inner, pos)?)
                    .map_err(|_| DbError::Codec("PC01 coord stream length exceeds usize".into()))?;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| DbError::Codec("PC01 coord stream overflow".into()))?;
                if end > inner.len() {
                    return Err(DbError::Codec("PC01 truncated coord stream".into()));
                }
                *stream = &inner[*pos..end];
                *pos = end;
            }
            if streams[0].len() < n || streams[1].len() < n || streams[2].len() < n {
                return Err(DbError::Codec("PC01 grid coordinate stream shorter than point_count".into()));
            }

            let mut sp = [0usize; 3];
            let mut p1 = [[0i32; 3]; 256];
            let mut p2 = [[0i32; 3]; 256];
            let mut seen = [0u8; 256];
            let min_stream_len = streams[0].len().min(streams[1].len()).min(streams[2].len());
            let mut coords = Vec::with_capacity(n.min(4096).min(min_stream_len));

            for i in 0..n {
                let r = rings.map_or(0usize, |rs| rs[i] as usize);
                let s = seen[r];
                let mut pt = [0.0f32; 3];
                for axis in 0..3 {
                    let zz = varint::decode_u64(streams[axis], &mut sp[axis])?;
                    if zz > u32::MAX as u64 {
                        return Err(DbError::Codec("PC01 grid delta exceeds u32".into()));
                    }
                    let dq = unzigzag_i32(zz as u32);
                    let pred = match s {
                        0 => 0i32,
                        1 => p1[r][axis],
                        _ => p1[r][axis].wrapping_mul(2).wrapping_sub(p2[r][axis]),
                    };
                    let q = pred.wrapping_add(dq);
                    pt[axis] = reconstruct_grid_f32(spec, q);
                    p2[r][axis] = p1[r][axis];
                    p1[r][axis] = q;
                }
                seen[r] = s.saturating_add(1);
                coords.push(pt);
            }
            if sp[0] != streams[0].len() || sp[1] != streams[1].len() || sp[2] != streams[2].len() {
                return Err(DbError::Codec("PC01 trailing bytes inside grid coordinate stream".into()));
            }

            let exc_count = usize::try_from(varint::decode_u64(inner, pos)?)
                .map_err(|_| DbError::Codec("PC01 exception count exceeds usize".into()))?;
            if exc_count > n.saturating_mul(3) {
                return Err(DbError::Codec("PC01 exception count exceeds coordinate count".into()));
            }
            let min_exc_bytes = exc_count
                .checked_mul(6)
                .ok_or_else(|| DbError::Codec("PC01 exception stream size overflow".into()))?;
            if inner.len().saturating_sub(*pos) < min_exc_bytes {
                return Err(DbError::Codec("PC01 truncated exception stream".into()));
            }
            let mut cur_idx = 0u64;
            for _ in 0..exc_count {
                let delta_idx = varint::decode_u64(inner, pos)?;
                cur_idx = cur_idx
                    .checked_add(delta_idx)
                    .ok_or_else(|| DbError::Codec("PC01 exception index overflow".into()))?;
                let cur_idx_usize = usize::try_from(cur_idx)
                    .map_err(|_| DbError::Codec("PC01 exception index exceeds usize".into()))?;
                if cur_idx_usize >= n {
                    return Err(DbError::Codec("PC01 exception index out of bounds".into()));
                }
                let axis = read_u8(inner, pos)? as usize;
                if axis >= 3 {
                    return Err(DbError::Codec(format!("PC01 invalid exception axis {axis}")));
                }
                let bits = read_u32_le(inner, pos)?;
                coords[cur_idx_usize][axis] = f32::from_bits(bits);
            }
            Ok(coords)
        }
        SUB_FLOAT_PRED_SHUFFLE => {
            let dx = decode_u32_4plane_shuffle(inner, pos, n)?;
            let dy = decode_u32_4plane_shuffle(inner, pos, n)?;
            let dz = decode_u32_4plane_shuffle(inner, pos, n)?;

            let mut p1 = [[0.0f32; 3]; 256];
            let mut p2 = [[0.0f32; 3]; 256];
            let mut seen = [0u8; 256];
            let mut coords = Vec::with_capacity(n);

            for i in 0..n {
                let r = rings.map_or(0usize, |rs| rs[i] as usize);
                let s = seen[r];
                let d_arr = [dx[i], dy[i], dz[i]];
                let mut pt = [0.0f32; 3];
                for axis in 0..3 {
                    let pred = predict_float_2nd(s, p1[r][axis], p2[r][axis]);
                    let ord_p = f32_bits_to_ordered(pred.to_bits());
                    let delta = unzigzag_i32(d_arr[axis]) as u32;
                    let ord_c = ord_p.wrapping_add(delta);
                    let c = f32::from_bits(ordered_to_f32_bits(ord_c));
                    pt[axis] = c;
                    p2[r][axis] = p1[r][axis];
                    p1[r][axis] = c;
                }
                seen[r] = s.saturating_add(1);
                coords.push(pt);
            }
            Ok(coords)
        }
        _ => Err(DbError::Codec(format!("PC01 unknown bit-exact sub-codec {sub}"))),
    }
}

/// Encode structured 3D LiDAR points **100% bit-exact losslessly** into a `PC01` frame.
pub fn encode_lidar_lossless(points: &[LidarPoint]) -> Result<Vec<u8>> {
    if points.len() > MAX_POINTS_PER_SWEEP {
        return Err(DbError::InvalidArgument(format!(
            "point cloud length {} exceeds MAX_POINTS_PER_SWEEP ({MAX_POINTS_PER_SWEEP})",
            points.len()
        )));
    }
    let raw_sha256 = sha256_lidar_points(points);
    let (min_xyz, max_xyz, centroid, has_non_finite) =
        compute_aabb_and_centroid(points.iter().map(|p| [p.x, p.y, p.z]));
    let flags = if has_non_finite {
        PC01_FLAG_HAS_NON_FINITE
    } else {
        0
    };

    if points.is_empty() {
        return wrap_pc01_frame(
            PointCloudMode::BitExactLidar,
            flags,
            0,
            0.0,
            min_xyz,
            max_xyz,
            centroid,
            raw_sha256,
            &[],
        );
    }

    let mut inner = Vec::with_capacity(points.len() * 8);
    // Encode auxiliary streams first so rings are immediately available during coordinate decode
    encode_lidar_aux_streams(points, &mut inner);
    let step_mm = encode_coords_bit_exact(
        points.len(),
        |i| [points[i].x, points[i].y, points[i].z],
        |i| points[i].ring,
        &mut inner,
    );

    wrap_pc01_frame(
        PointCloudMode::BitExactLidar,
        flags,
        points.len(),
        step_mm,
        min_xyz,
        max_xyz,
        centroid,
        raw_sha256,
        &inner,
    )
}

/// Decode a `PC01` bit-exact `LidarPoint` cloud, verifying CRC32C and exact SHA-256 bit parity.
pub fn decode_lidar_lossless(encoded: &[u8]) -> Result<(PointCloudHeader, Vec<LidarPoint>)> {
    let (hdr, inner) = unwrap_pc01_payload(encoded, PointCloudMode::BitExactLidar)?;
    let n = hdr.point_count as usize;
    if n == 0 {
        if !inner.is_empty() {
            return Err(DbError::Codec("PC01 non-empty payload for 0-point cloud".into()));
        }
        let empty_sha = sha256_lidar_points(&[]);
        if empty_sha != hdr.raw_sha256 {
            return Err(DbError::Corruption("PC01 SHA-256 mismatch on empty cloud".into()));
        }
        verify_bit_exact_aabb(&hdr, std::iter::empty())?;
        return Ok((hdr, Vec::new()));
    }

    let mut pos = 0usize;
    let (rings, intensities, timestamps) = decode_lidar_aux_streams(&inner, &mut pos, n)?;
    let coords = decode_coords_bit_exact(&inner, &mut pos, n, Some(&rings))?;
    if pos != inner.len() {
        return Err(DbError::Codec("PC01 trailing unexpected bytes in payload".into()));
    }

    let mut points = Vec::with_capacity(n);
    for i in 0..n {
        points.push(LidarPoint {
            x: coords[i][0],
            y: coords[i][1],
            z: coords[i][2],
            intensity: intensities[i],
            ring: rings[i],
            timestamp_offset_us: timestamps[i],
        });
    }

    let actual_sha = sha256_lidar_points(&points);
    if actual_sha != hdr.raw_sha256 {
        return Err(DbError::Corruption(
            "PC01 SHA-256 verification failed: decoded IEEE-754 bits do not match header digest"
                .into(),
        ));
    }
    verify_bit_exact_aabb(&hdr, points.iter().map(|p| [p.x, p.y, p.z]))?;

    Ok((hdr, points))
}

/// Encode general `[f32; 3]` XYZ points **100% bit-exact losslessly** into a `PC01` frame.
pub fn encode_xyz_lossless(points: &[[f32; 3]]) -> Result<Vec<u8>> {
    if points.len() > MAX_POINTS_PER_SWEEP {
        return Err(DbError::InvalidArgument(format!(
            "point cloud length {} exceeds MAX_POINTS_PER_SWEEP ({MAX_POINTS_PER_SWEEP})",
            points.len()
        )));
    }
    let raw_sha256 = sha256_xyz_points(points);
    let (min_xyz, max_xyz, centroid, has_non_finite) =
        compute_aabb_and_centroid(points.iter().copied());
    let flags = if has_non_finite {
        PC01_FLAG_HAS_NON_FINITE
    } else {
        0
    };

    if points.is_empty() {
        return wrap_pc01_frame(
            PointCloudMode::BitExactXyz,
            flags,
            0,
            0.0,
            min_xyz,
            max_xyz,
            centroid,
            raw_sha256,
            &[],
        );
    }

    let mut inner = Vec::with_capacity(points.len() * 6);
    let step_mm = encode_coords_bit_exact(points.len(), |i| points[i], |_| 0, &mut inner);

    wrap_pc01_frame(
        PointCloudMode::BitExactXyz,
        flags,
        points.len(),
        step_mm,
        min_xyz,
        max_xyz,
        centroid,
        raw_sha256,
        &inner,
    )
}

/// Decode a `PC01` bit-exact `[f32; 3]` XYZ point cloud, verifying CRC32C and SHA-256 bit parity.
pub fn decode_xyz_lossless(encoded: &[u8]) -> Result<(PointCloudHeader, Vec<[f32; 3]>)> {
    let (hdr, inner) = unwrap_pc01_payload(encoded, PointCloudMode::BitExactXyz)?;
    let n = hdr.point_count as usize;
    if n == 0 {
        if !inner.is_empty() {
            return Err(DbError::Codec("PC01 non-empty payload for 0-point cloud".into()));
        }
        if sha256_xyz_points(&[]) != hdr.raw_sha256 {
            return Err(DbError::Corruption("PC01 SHA-256 mismatch on empty XYZ cloud".into()));
        }
        verify_bit_exact_aabb(&hdr, std::iter::empty())?;
        return Ok((hdr, Vec::new()));
    }

    let mut pos = 0usize;
    let coords = decode_coords_bit_exact(&inner, &mut pos, n, None)?;
    if pos != inner.len() {
        return Err(DbError::Codec("PC01 trailing bytes in XYZ payload".into()));
    }

    let actual_sha = sha256_xyz_points(&coords);
    if actual_sha != hdr.raw_sha256 {
        return Err(DbError::Corruption(
            "PC01 XYZ SHA-256 verification failed".into(),
        ));
    }
    verify_bit_exact_aabb(&hdr, coords.iter().copied())?;
    Ok((hdr, coords))
}

// ============================================================================
// 5. Quantized-Millimeter Octree / Morton-Z Mode (`encode_quantized_mm`)
// ============================================================================

fn encode_lidar_aux_morton_order(points: &[LidarPoint], out: &mut Vec<u8>) {
    let n = points.len();
    // 1. Ring stream: 1st-order delta (spatially adjacent points share identical or neighbor rings)
    out.reserve(n * 3);
    let mut prev_ring = 0u8;
    for p in points {
        out.push(p.ring.wrapping_sub(prev_ring));
        prev_ring = p.ring;
    }

    // 2. Intensity stream: 1st-order global delta + zigzag varint (local surface reflectance smoothness)
    let mut prev_int = 0u16;
    for p in points {
        let di = p.intensity.wrapping_sub(prev_int) as i16;
        prev_int = p.intensity;
        varint::encode_u64(zigzag_i16(di) as u64, out);
    }

    // 3. Timestamp stream: 1st-order global delta + zigzag varint (spatially adjacent points share azimuth)
    let mut prev_ts = 0u32;
    for p in points {
        let dt = p.timestamp_offset_us.wrapping_sub(prev_ts) as i32;
        prev_ts = p.timestamp_offset_us;
        varint::encode_u64(zigzag_i32(dt) as u64, out);
    }
}

fn decode_lidar_aux_morton_order(
    inner: &[u8],
    pos: &mut usize,
    n: usize,
) -> Result<(Vec<u8>, Vec<u16>, Vec<u32>)> {
    let rings_end = pos
        .checked_add(n)
        .ok_or_else(|| DbError::Codec("PC01 morton ring slice overflow".into()))?;
    if rings_end > inner.len() {
        return Err(DbError::Codec("PC01 truncated morton ring stream".into()));
    }
    let mut rings = Vec::with_capacity(n.min(4096));
    let mut prev_ring = 0u8;
    for &dr in &inner[*pos..rings_end] {
        prev_ring = prev_ring.wrapping_add(dr);
        rings.push(prev_ring);
    }
    *pos = rings_end;

    let rem_int = inner.len().saturating_sub(*pos);
    if rem_int < n {
        return Err(DbError::Codec("PC01 truncated morton intensity stream".into()));
    }
    let mut intensities = Vec::with_capacity(n.min(4096).min(rem_int));
    let mut prev_int = 0u16;
    for _ in 0..n {
        let zz = varint::decode_u64(inner, pos)?;
        if zz > u16::MAX as u64 {
            return Err(DbError::Codec("PC01 morton intensity delta out of range".into()));
        }
        let di = unzigzag_i16(zz as u16) as u16;
        prev_int = prev_int.wrapping_add(di);
        intensities.push(prev_int);
    }

    let rem_ts = inner.len().saturating_sub(*pos);
    if rem_ts < n {
        return Err(DbError::Codec("PC01 truncated morton timestamp stream".into()));
    }
    let mut timestamps = Vec::with_capacity(n.min(4096).min(rem_ts));
    let mut prev_ts = 0u32;
    for _ in 0..n {
        let zz = varint::decode_u64(inner, pos)?;
        if zz > u32::MAX as u64 {
            return Err(DbError::Codec("PC01 morton timestamp delta out of range".into()));
        }
        let dt = unzigzag_i32(zz as u32) as u32;
        prev_ts = prev_ts.wrapping_add(dt);
        timestamps.push(prev_ts);
    }

    Ok((rings, intensities, timestamps))
}

fn encode_morton_sorted_xyz_deltas(codes: &[u64], out: &mut Vec<u8>) {
    let n = codes.len();
    let mut xs = Vec::with_capacity(n * 2);
    let mut ys = Vec::with_capacity(n * 2);
    let mut zs = Vec::with_capacity(n * 2);
    let mut px = 0i32;
    let mut py = 0i32;
    let mut pz = 0i32;
    for &code in codes {
        let (gx, gy, gz) = deinterleave_bits_21(code);
        let ix = gx as i32;
        let iy = gy as i32;
        let iz = gz as i32;
        varint::encode_u64(zigzag_i32(ix - px) as u64, &mut xs);
        varint::encode_u64(zigzag_i32(iy - py) as u64, &mut ys);
        varint::encode_u64(zigzag_i32(iz - pz) as u64, &mut zs);
        px = ix;
        py = iy;
        pz = iz;
    }
    varint::encode_u64(xs.len() as u64, out);
    out.extend_from_slice(&xs);
    varint::encode_u64(ys.len() as u64, out);
    out.extend_from_slice(&ys);
    varint::encode_u64(zs.len() as u64, out);
    out.extend_from_slice(&zs);
}

fn decode_morton_sorted_xyz_deltas(
    inner: &[u8],
    pos: &mut usize,
    n: usize,
    min_xyz: [f32; 3],
    step_m: f64,
) -> Result<Vec<[f32; 3]>> {
    let mut streams: [&[u8]; 3] = [&[], &[], &[]];
    for stream in &mut streams {
        let len = usize::try_from(varint::decode_u64(inner, pos)?)
            .map_err(|_| DbError::Codec("PC01 morton XYZ stream length exceeds usize".into()))?;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| DbError::Codec("PC01 morton XYZ stream overflow".into()))?;
        if end > inner.len() {
            return Err(DbError::Codec("PC01 truncated morton XYZ stream".into()));
        }
        *stream = &inner[*pos..end];
        *pos = end;
    }
    if streams[0].len() < n || streams[1].len() < n || streams[2].len() < n {
        return Err(DbError::Codec(
            "PC01 morton XYZ stream shorter than point_count".into(),
        ));
    }
    let mut sp = [0usize; 3];
    let mut prev = [0i32; 3];
    let min_stream_len = streams[0].len().min(streams[1].len()).min(streams[2].len());
    let mut out = Vec::with_capacity(n.min(4096).min(min_stream_len));
    let max21 = ((1u32 << 21) - 1) as i32;
    for _ in 0..n {
        for axis in 0..3 {
            let zz = varint::decode_u64(streams[axis], &mut sp[axis])?;
            if zz > u32::MAX as u64 {
                return Err(DbError::Codec("PC01 morton XYZ delta exceeds u32".into()));
            }
            let d = unzigzag_i32(zz as u32);
            prev[axis] = prev[axis]
                .checked_add(d)
                .ok_or_else(|| DbError::Codec("PC01 morton XYZ coord overflow".into()))?;
            if prev[axis] < 0 || prev[axis] > max21 {
                return Err(DbError::Codec("PC01 morton XYZ coord out of 21-bit bounds".into()));
            }
        }
        out.push([
            (min_xyz[0] as f64 + (prev[0] as f64) * step_m) as f32,
            (min_xyz[1] as f64 + (prev[1] as f64) * step_m) as f32,
            (min_xyz[2] as f64 + (prev[2] as f64) * step_m) as f32,
        ]);
    }
    if sp[0] != streams[0].len() || sp[1] != streams[1].len() || sp[2] != streams[2].len() {
        return Err(DbError::Codec(
            "PC01 trailing bytes inside morton XYZ stream".into(),
        ));
    }
    Ok(out)
}

fn is_scanline_ordered_lidar(points: &[LidarPoint], min_xyz: [f32; 3], inv_step_m: f64) -> bool {
    if points.len() < 16 {
        return false;
    }
    let sample_n = points.len().min(512);
    let mut p1 = [[0i64; 3]; 256];
    let mut p2 = [[0i64; 3]; 256];
    let mut seen = [0u8; 256];
    let mut sum_d1 = 0u64;
    let mut sum_d2 = 0u64;
    let mut cnt = 0u64;
    let max21 = ((1u32 << 21) - 1) as i64;

    for p in &points[..sample_n] {
        let r = p.ring as usize;
        let q = [
            (((p.x as f64 - min_xyz[0] as f64) * inv_step_m).round() as i64).clamp(0, max21),
            (((p.y as f64 - min_xyz[1] as f64) * inv_step_m).round() as i64).clamp(0, max21),
            (((p.z as f64 - min_xyz[2] as f64) * inv_step_m).round() as i64).clamp(0, max21),
        ];
        if seen[r] >= 2 {
            for a in 0..3 {
                let d1 = (q[a] - p1[r][a]).unsigned_abs();
                let pred2 = 2 * p1[r][a] - p2[r][a];
                let d2 = (q[a] - pred2).unsigned_abs();
                sum_d1 = sum_d1.saturating_add(d1);
                sum_d2 = sum_d2.saturating_add(d2);
            }
            cnt += 1;
        }
        p2[r] = p1[r];
        p1[r] = q;
        seen[r] = seen[r].saturating_add(1);
    }
    // Scanline-ordered sweeps have tiny 2nd-order differences compared to 1st-order jumps
    cnt >= 8 && (sum_d2.saturating_mul(3) < sum_d1 || sum_d2 < cnt.saturating_mul(90))
}

#[inline]
fn quantize_unshifted_i64(coord: f32, inv_step_m: f64, axis: usize) -> Result<i64> {
    const MAX_ABS_QUANT: i64 = i64::MAX / 2;
    const MAX_ABS_QUANT_F64: f64 = MAX_ABS_QUANT as f64;
    let scaled = (coord as f64) * inv_step_m;
    if !scaled.is_finite() || scaled < -MAX_ABS_QUANT_F64 || scaled > MAX_ABS_QUANT_F64 {
        return Err(DbError::InvalidArgument(format!(
            "PC01 quantized coordinate {coord} on axis {axis} exceeds representable unshifted i64 range"
        )));
    }
    let rounded = scaled.round();
    if !rounded.is_finite() || rounded < -MAX_ABS_QUANT_F64 || rounded > MAX_ABS_QUANT_F64 {
        return Err(DbError::InvalidArgument(format!(
            "PC01 quantized coordinate {coord} on axis {axis} overflows i64 range"
        )));
    }
    let q = rounded as i64;
    if !(-MAX_ABS_QUANT..=MAX_ABS_QUANT).contains(&q) {
        return Err(DbError::InvalidArgument(format!(
            "PC01 quantized coordinate {coord} on axis {axis} exceeds safe delta bounds"
        )));
    }
    Ok(q)
}

fn encode_scanline_quant_lidar(
    points: &[LidarPoint],
    min_xyz: [f32; 3],
    inv_step_m: f64,
    step_m: f64,
    out: &mut Vec<u8>,
) -> Vec<LidarPoint> {
    let n = points.len();
    out.push(SUB_SCANLINE_QUANT);
    encode_lidar_aux_streams(points, out);

    let mut xs = Vec::with_capacity(n * 2);
    let mut ys = Vec::with_capacity(n * 2);
    let mut zs = Vec::with_capacity(n * 2);
    let mut p1 = [[0i32; 3]; 256];
    let mut p2 = [[0i32; 3]; 256];
    let mut seen = [0u8; 256];
    let max21 = ((1u32 << 21) - 1) as i64;
    let mut recon = Vec::with_capacity(n);

    for p in points {
        let r = p.ring as usize;
        let s = seen[r];
        let q = [
            (((p.x as f64 - min_xyz[0] as f64) * inv_step_m).round() as i64).clamp(0, max21) as i32,
            (((p.y as f64 - min_xyz[1] as f64) * inv_step_m).round() as i64).clamp(0, max21) as i32,
            (((p.z as f64 - min_xyz[2] as f64) * inv_step_m).round() as i64).clamp(0, max21) as i32,
        ];
        for axis in 0..3 {
            let pred = match s {
                0 => 0i32,
                1 => p1[r][axis],
                _ => p1[r][axis].wrapping_mul(2).wrapping_sub(p2[r][axis]),
            };
            let dq = q[axis].wrapping_sub(pred);
            let zz = zigzag_i32(dq) as u64;
            match axis {
                0 => varint::encode_u64(zz, &mut xs),
                1 => varint::encode_u64(zz, &mut ys),
                _ => varint::encode_u64(zz, &mut zs),
            }
            p2[r][axis] = p1[r][axis];
            p1[r][axis] = q[axis];
        }
        seen[r] = s.saturating_add(1);
        recon.push(LidarPoint {
            x: (min_xyz[0] as f64 + (q[0] as f64) * step_m) as f32,
            y: (min_xyz[1] as f64 + (q[1] as f64) * step_m) as f32,
            z: (min_xyz[2] as f64 + (q[2] as f64) * step_m) as f32,
            intensity: p.intensity,
            ring: p.ring,
            timestamp_offset_us: p.timestamp_offset_us,
        });
    }

    varint::encode_u64(xs.len() as u64, out);
    out.extend_from_slice(&xs);
    varint::encode_u64(ys.len() as u64, out);
    out.extend_from_slice(&ys);
    varint::encode_u64(zs.len() as u64, out);
    out.extend_from_slice(&zs);
    recon
}

fn decode_scanline_quant_lidar(
    inner: &[u8],
    pos: &mut usize,
    n: usize,
    min_xyz: [f32; 3],
    step_m: f64,
) -> Result<Vec<LidarPoint>> {
    let (rings, intensities, timestamps) = decode_lidar_aux_streams(inner, pos, n)?;
    let mut streams: [&[u8]; 3] = [&[], &[], &[]];
    for stream in &mut streams {
        let len = usize::try_from(varint::decode_u64(inner, pos)?)
            .map_err(|_| DbError::Codec("PC01 scanline quantized stream length exceeds usize".into()))?;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| DbError::Codec("PC01 scanline quantized stream overflow".into()))?;
        if end > inner.len() {
            return Err(DbError::Codec("PC01 truncated scanline quantized stream".into()));
        }
        *stream = &inner[*pos..end];
        *pos = end;
    }
    if streams[0].len() < n || streams[1].len() < n || streams[2].len() < n {
        return Err(DbError::Codec(
            "PC01 scanline quantized stream shorter than point_count".into(),
        ));
    }

    let mut sp = [0usize; 3];
    let mut p1 = [[0i32; 3]; 256];
    let mut p2 = [[0i32; 3]; 256];
    let mut seen = [0u8; 256];
    let max21 = ((1u32 << 21) - 1) as i32;
    let min_stream_len = streams[0].len().min(streams[1].len()).min(streams[2].len());
    let mut points = Vec::with_capacity(n.min(4096).min(min_stream_len));

    for i in 0..n {
        let r = rings[i] as usize;
        let s = seen[r];
        let mut q = [0i32; 3];
        for axis in 0..3 {
            let zz = varint::decode_u64(streams[axis], &mut sp[axis])?;
            if zz > u32::MAX as u64 {
                return Err(DbError::Codec("PC01 scanline quantized delta exceeds u32".into()));
            }
            let dq = unzigzag_i32(zz as u32);
            let pred = match s {
                0 => 0i32,
                1 => p1[r][axis],
                _ => p1[r][axis].wrapping_mul(2).wrapping_sub(p2[r][axis]),
            };
            let v = pred.wrapping_add(dq);
            if v < 0 || v > max21 {
                return Err(DbError::Codec("PC01 scanline quantized coord out of bounds".into()));
            }
            q[axis] = v;
            p2[r][axis] = p1[r][axis];
            p1[r][axis] = v;
        }
        seen[r] = s.saturating_add(1);
        points.push(LidarPoint {
            x: (min_xyz[0] as f64 + (q[0] as f64) * step_m) as f32,
            y: (min_xyz[1] as f64 + (q[1] as f64) * step_m) as f32,
            z: (min_xyz[2] as f64 + (q[2] as f64) * step_m) as f32,
            intensity: intensities[i],
            ring: rings[i],
            timestamp_offset_us: timestamps[i],
        });
    }
    if sp[0] != streams[0].len() || sp[1] != streams[1].len() || sp[2] != streams[2].len() {
        return Err(DbError::Codec(
            "PC01 trailing bytes inside scanline quantized stream".into(),
        ));
    }
    Ok(points)
}

/// Encode structured 3D LiDAR points using **Quantized-Millimeter Octree / Scanline** compression
/// (`resolution_mm`, e.g., `1.0` for `< 0.5 mm` accuracy or `0.1` for `< 0.05 mm` accuracy).
///
/// Automatically picks 2nd-order per-ring scanline quantization for structured LiDAR sweeps or
/// 63-bit 3D Morton Z-order octree sorting (`interleave_bits_21`) for unordered spatial clouds,
/// achieving **`8×–20×` compression**!
pub fn encode_quantized_mm(points: &[LidarPoint], resolution_mm: f32) -> Result<Vec<u8>> {
    encode_quantized_mm_inner(points, resolution_mm, false)
}

/// Explicitly encode structured 3D LiDAR points in **63-bit 3D Morton Z-order Octree** spatial
/// layout at `resolution_mm` (sets [`PC01_FLAG_MORTON_SORTED`]).
pub fn encode_morton_octree_mm(points: &[LidarPoint], resolution_mm: f32) -> Result<Vec<u8>> {
    encode_quantized_mm_inner(points, resolution_mm, true)
}

fn encode_quantized_mm_inner(
    points: &[LidarPoint],
    resolution_mm: f32,
    force_morton: bool,
) -> Result<Vec<u8>> {
    if !resolution_mm.is_finite() || !(0.01..=100.0).contains(&resolution_mm) {
        return Err(DbError::InvalidArgument(format!(
            "resolution_mm {resolution_mm} must be finite and within [0.01, 100.0]"
        )));
    }
    if points.len() > MAX_POINTS_PER_SWEEP {
        return Err(DbError::InvalidArgument(format!(
            "point cloud length {} exceeds MAX_POINTS_PER_SWEEP ({MAX_POINTS_PER_SWEEP})",
            points.len()
        )));
    }
    for (idx, p) in points.iter().enumerate() {
        if !p.x.is_finite() || !p.y.is_finite() || !p.z.is_finite() {
            return Err(DbError::InvalidArgument(format!(
                "non-finite coordinate at point {idx} is not allowed in quantized-mm octree mode"
            )));
        }
    }

    if points.is_empty() {
        return wrap_pc01_frame(
            PointCloudMode::QuantizedMmLidar,
            PC01_FLAG_MORTON_SORTED,
            0,
            resolution_mm,
            [0.0; 3],
            [0.0; 3],
            [0.0; 3],
            sha256_lidar_points(&[]),
            &[],
        );
    }

    let (min_xyz, max_xyz, _raw_centroid, _) =
        compute_aabb_and_centroid(points.iter().map(|p| [p.x, p.y, p.z]));
    let inv_step_m = 1000.0_f64 / (resolution_mm as f64);
    let step_m = (resolution_mm as f64) * 0.001_f64;

    let max_span_steps = [
        ((max_xyz[0] as f64 - min_xyz[0] as f64) * inv_step_m).round(),
        ((max_xyz[1] as f64 - min_xyz[1] as f64) * inv_step_m).round(),
        ((max_xyz[2] as f64 - min_xyz[2] as f64) * inv_step_m).round(),
    ];
    let fits_morton_21 = max_span_steps
        .iter()
        .all(|&s| s.is_finite() && s >= 0.0 && s <= ((1u32 << 21) - 1) as f64);

    let mut inner = Vec::with_capacity(points.len() * 6);
    let mut flags = 0u16;

    let reconstructed: Vec<LidarPoint> =
        if fits_morton_21 && !force_morton && is_scanline_ordered_lidar(points, min_xyz, inv_step_m)
        {
            encode_scanline_quant_lidar(points, min_xyz, inv_step_m, step_m, &mut inner)
        } else if fits_morton_21 {
            flags |= PC01_FLAG_MORTON_SORTED;

            let mut entries: Vec<(u64, usize)> = Vec::with_capacity(points.len());
            for (i, p) in points.iter().enumerate() {
                let gx = (((p.x as f64 - min_xyz[0] as f64) * inv_step_m).round() as i64)
                    .clamp(0, ((1u32 << 21) - 1) as i64) as u32;
                let gy = (((p.y as f64 - min_xyz[1] as f64) * inv_step_m).round() as i64)
                    .clamp(0, ((1u32 << 21) - 1) as i64) as u32;
                let gz = (((p.z as f64 - min_xyz[2] as f64) * inv_step_m).round() as i64)
                    .clamp(0, ((1u32 << 21) - 1) as i64) as u32;
                entries.push((interleave_bits_21(gx, gy, gz), i));
            }
            entries.sort_unstable_by_key(|&(code, _)| code);

            let sorted_codes: Vec<u64> = entries.iter().map(|&(c, _)| c).collect();
            inner.push(SUB_MORTON_XYZ_DELTA_QUANT);
            encode_morton_sorted_xyz_deltas(&sorted_codes, &mut inner);

            let mut sorted_pts = Vec::with_capacity(points.len());
            for &(code, orig_i) in &entries {
                let (gx, gy, gz) = deinterleave_bits_21(code);
                let p = points[orig_i];
                sorted_pts.push(LidarPoint {
                    x: (min_xyz[0] as f64 + (gx as f64) * step_m) as f32,
                    y: (min_xyz[1] as f64 + (gy as f64) * step_m) as f32,
                    z: (min_xyz[2] as f64 + (gz as f64) * step_m) as f32,
                    intensity: p.intensity,
                    ring: p.ring,
                    timestamp_offset_us: p.timestamp_offset_us,
                });
            }
            encode_lidar_aux_morton_order(&sorted_pts, &mut inner);
            sorted_pts
        } else {
            // Fallback for giant >2km world-coordinate spans: quantized i64 scanline delta
            inner.push(SUB_UNSHIFTED_QUANT);
            let mut prev = [0i64; 3];
            let mut qpts = Vec::with_capacity(points.len());
            for p in points {
                let qx = quantize_unshifted_i64(p.x, inv_step_m, 0)?;
                let qy = quantize_unshifted_i64(p.y, inv_step_m, 1)?;
                let qz = quantize_unshifted_i64(p.z, inv_step_m, 2)?;
                let dx = qx.checked_sub(prev[0]).ok_or_else(|| {
                    DbError::InvalidArgument("PC01 quantized X delta overflow".into())
                })?;
                let dy = qy.checked_sub(prev[1]).ok_or_else(|| {
                    DbError::InvalidArgument("PC01 quantized Y delta overflow".into())
                })?;
                let dz = qz.checked_sub(prev[2]).ok_or_else(|| {
                    DbError::InvalidArgument("PC01 quantized Z delta overflow".into())
                })?;
                varint::encode_i64(dx, &mut inner);
                varint::encode_i64(dy, &mut inner);
                varint::encode_i64(dz, &mut inner);
                prev = [qx, qy, qz];
                qpts.push(LidarPoint {
                    x: ((qx as f64) * step_m) as f32,
                    y: ((qy as f64) * step_m) as f32,
                    z: ((qz as f64) * step_m) as f32,
                    intensity: p.intensity,
                    ring: p.ring,
                    timestamp_offset_us: p.timestamp_offset_us,
                });
            }
            encode_lidar_aux_streams(&qpts, &mut inner);
            qpts
        };

    let (q_min, q_max, q_centroid, _) =
        compute_aabb_and_centroid(reconstructed.iter().map(|p| [p.x, p.y, p.z]));
    let header_min = if fits_morton_21 { min_xyz } else { q_min };
    let header_max = [
        q_max[0].max(max_xyz[0]),
        q_max[1].max(max_xyz[1]),
        q_max[2].max(max_xyz[2]),
    ];
    let recon_sha256 = sha256_lidar_points(&reconstructed);

    wrap_pc01_frame(
        PointCloudMode::QuantizedMmLidar,
        flags,
        reconstructed.len(),
        resolution_mm,
        header_min,
        header_max,
        q_centroid,
        recon_sha256,
        &inner,
    )
}

/// Decode a `PC01` quantized-millimeter octree/scanline `LidarPoint` cloud.
pub fn decode_quantized_mm(encoded: &[u8]) -> Result<(PointCloudHeader, Vec<LidarPoint>)> {
    let (hdr, inner) = unwrap_pc01_payload(encoded, PointCloudMode::QuantizedMmLidar)?;
    let n = hdr.point_count as usize;
    if !hdr.quant_step_mm.is_finite() || !(0.01..=100.0).contains(&hdr.quant_step_mm) {
        return Err(DbError::Codec(format!(
            "PC01 invalid quant_step_mm {}",
            hdr.quant_step_mm
        )));
    }
    let step_m = (hdr.quant_step_mm as f64) * 0.001_f64;
    if n == 0 {
        if !inner.is_empty() {
            return Err(DbError::Codec("PC01 non-empty quantized payload for 0 points".into()));
        }
        if sha256_lidar_points(&[]) != hdr.raw_sha256 {
            return Err(DbError::Corruption(
                "PC01 quantized SHA-256 mismatch on empty cloud".into(),
            ));
        }
        verify_quantized_aabb(&hdr, std::iter::empty(), step_m)?;
        return Ok((hdr, Vec::new()));
    }

    let mut pos = 0usize;
    let sub = read_u8(&inner, &mut pos)?;

    let points = if sub == SUB_SCANLINE_QUANT {
        decode_scanline_quant_lidar(&inner, &mut pos, n, hdr.min_xyz, step_m)?
    } else {
        let (coords, use_morton_aux) = match sub {
            SUB_MORTON_XYZ_DELTA_QUANT => (
                decode_morton_sorted_xyz_deltas(&inner, &mut pos, n, hdr.min_xyz, step_m)?,
                true,
            ),
            SUB_MORTON_OCTREE_QUANT => {
                let remaining = inner.len().saturating_sub(pos);
                let min_wire = n.checked_mul(4).ok_or_else(|| {
                    DbError::Codec("PC01 Morton octree minimum wire size overflow".into())
                })?;
                if remaining < min_wire {
                    return Err(DbError::Codec(
                        "PC01 truncated Morton octree payload for declared point_count".into(),
                    ));
                }
                let mut morton = 0u64;
                let mut out = Vec::with_capacity(n.min(4096).min(remaining));
                for _ in 0..n {
                    let dm = varint::decode_u64(&inner, &mut pos)?;
                    morton = morton
                        .checked_add(dm)
                        .ok_or_else(|| DbError::Codec("PC01 Morton code overflow".into()))?;
                    if (morton >> 63) != 0 {
                        return Err(DbError::Codec("PC01 invalid 63-bit Morton code".into()));
                    }
                    let (gx, gy, gz) = deinterleave_bits_21(morton);
                    out.push([
                        (hdr.min_xyz[0] as f64 + (gx as f64) * step_m) as f32,
                        (hdr.min_xyz[1] as f64 + (gy as f64) * step_m) as f32,
                        (hdr.min_xyz[2] as f64 + (gz as f64) * step_m) as f32,
                    ]);
                }
                (out, false)
            }
            SUB_UNSHIFTED_QUANT => {
                let remaining = inner.len().saturating_sub(pos);
                let min_wire = n.checked_mul(6).ok_or_else(|| {
                    DbError::Codec("PC01 unshifted quantized minimum wire size overflow".into())
                })?;
                if remaining < min_wire {
                    return Err(DbError::Codec(
                        "PC01 truncated unshifted quantized payload for declared point_count".into(),
                    ));
                }
                let mut prev = [0i64; 3];
                let mut out = Vec::with_capacity(n.min(4096).min(remaining));
                for _ in 0..n {
                    for slot in &mut prev {
                        let d = varint::decode_i64(&inner, &mut pos)?;
                        *slot = slot
                            .checked_add(d)
                            .ok_or_else(|| DbError::Codec("PC01 quantized delta overflow".into()))?;
                    }
                    out.push([
                        ((prev[0] as f64) * step_m) as f32,
                        ((prev[1] as f64) * step_m) as f32,
                        ((prev[2] as f64) * step_m) as f32,
                    ]);
                }
                (out, false)
            }
            _ => return Err(DbError::Codec(format!("PC01 unknown quantized sub-codec {sub}"))),
        };

        let (rings, intensities, timestamps) = if use_morton_aux {
            decode_lidar_aux_morton_order(&inner, &mut pos, n)?
        } else {
            decode_lidar_aux_streams(&inner, &mut pos, n)?
        };
        let mut pts = Vec::with_capacity(n);
        for i in 0..n {
            pts.push(LidarPoint {
                x: coords[i][0],
                y: coords[i][1],
                z: coords[i][2],
                intensity: intensities[i],
                ring: rings[i],
                timestamp_offset_us: timestamps[i],
            });
        }
        pts
    };

    if pos != inner.len() {
        return Err(DbError::Codec("PC01 trailing bytes in quantized payload".into()));
    }

    if sha256_lidar_points(&points) != hdr.raw_sha256 {
        return Err(DbError::Corruption(
            "PC01 quantized SHA-256 verification failed".into(),
        ));
    }
    verify_quantized_aabb(&hdr, points.iter().map(|p| [p.x, p.y, p.z]), step_m)?;

    Ok((hdr, points))
}

/// Encode general `[f32; 3]` XYZ points with **Quantized-Millimeter Morton-Z Octree** compression.
pub fn encode_xyz_quantized_mm(points: &[[f32; 3]], resolution_mm: f32) -> Result<Vec<u8>> {
    if !resolution_mm.is_finite() || !(0.01..=100.0).contains(&resolution_mm) {
        return Err(DbError::InvalidArgument(format!(
            "resolution_mm {resolution_mm} must be finite and within [0.01, 100.0]"
        )));
    }
    if points.len() > MAX_POINTS_PER_SWEEP {
        return Err(DbError::InvalidArgument(format!(
            "point cloud length {} exceeds MAX_POINTS_PER_SWEEP ({MAX_POINTS_PER_SWEEP})",
            points.len()
        )));
    }
    for (idx, p) in points.iter().enumerate() {
        if !p[0].is_finite() || !p[1].is_finite() || !p[2].is_finite() {
            return Err(DbError::InvalidArgument(format!(
                "non-finite XYZ coordinate at index {idx}"
            )));
        }
    }
    if points.is_empty() {
        return wrap_pc01_frame(
            PointCloudMode::QuantizedMmXyz,
            PC01_FLAG_MORTON_SORTED,
            0,
            resolution_mm,
            [0.0; 3],
            [0.0; 3],
            [0.0; 3],
            sha256_xyz_points(&[]),
            &[],
        );
    }

    let (min_xyz, max_xyz, _, _) = compute_aabb_and_centroid(points.iter().copied());
    let inv_step_m = 1000.0_f64 / (resolution_mm as f64);
    let step_m = (resolution_mm as f64) * 0.001_f64;

    let fits_morton_21 = [0, 1, 2].iter().all(|&a| {
        let s = ((max_xyz[a] as f64 - min_xyz[a] as f64) * inv_step_m).round();
        s.is_finite() && s >= 0.0 && s <= ((1u32 << 21) - 1) as f64
    });

    let mut inner = Vec::with_capacity(points.len() * 4);
    let mut flags = 0u16;

    let reconstructed: Vec<[f32; 3]> = if fits_morton_21 {
        flags |= PC01_FLAG_MORTON_SORTED;
        inner.push(SUB_MORTON_XYZ_DELTA_QUANT);
        let mut codes: Vec<u64> = Vec::with_capacity(points.len());
        for p in points {
            let gx = (((p[0] as f64 - min_xyz[0] as f64) * inv_step_m).round() as i64)
                .clamp(0, ((1u32 << 21) - 1) as i64) as u32;
            let gy = (((p[1] as f64 - min_xyz[1] as f64) * inv_step_m).round() as i64)
                .clamp(0, ((1u32 << 21) - 1) as i64) as u32;
            let gz = (((p[2] as f64 - min_xyz[2] as f64) * inv_step_m).round() as i64)
                .clamp(0, ((1u32 << 21) - 1) as i64) as u32;
            codes.push(interleave_bits_21(gx, gy, gz));
        }
        codes.sort_unstable();
        encode_morton_sorted_xyz_deltas(&codes, &mut inner);
        let mut pts = Vec::with_capacity(codes.len());
        for &code in &codes {
            let (gx, gy, gz) = deinterleave_bits_21(code);
            pts.push([
                (min_xyz[0] as f64 + (gx as f64) * step_m) as f32,
                (min_xyz[1] as f64 + (gy as f64) * step_m) as f32,
                (min_xyz[2] as f64 + (gz as f64) * step_m) as f32,
            ]);
        }
        pts
    } else {
        inner.push(SUB_UNSHIFTED_QUANT);
        let mut prev = [0i64; 3];
        let mut pts = Vec::with_capacity(points.len());
        for p in points {
            let qx = quantize_unshifted_i64(p[0], inv_step_m, 0)?;
            let qy = quantize_unshifted_i64(p[1], inv_step_m, 1)?;
            let qz = quantize_unshifted_i64(p[2], inv_step_m, 2)?;
            let dx = qx.checked_sub(prev[0]).ok_or_else(|| {
                DbError::InvalidArgument("PC01 quantized XYZ X delta overflow".into())
            })?;
            let dy = qy.checked_sub(prev[1]).ok_or_else(|| {
                DbError::InvalidArgument("PC01 quantized XYZ Y delta overflow".into())
            })?;
            let dz = qz.checked_sub(prev[2]).ok_or_else(|| {
                DbError::InvalidArgument("PC01 quantized XYZ Z delta overflow".into())
            })?;
            varint::encode_i64(dx, &mut inner);
            varint::encode_i64(dy, &mut inner);
            varint::encode_i64(dz, &mut inner);
            prev = [qx, qy, qz];
            pts.push([
                ((qx as f64) * step_m) as f32,
                ((qy as f64) * step_m) as f32,
                ((qz as f64) * step_m) as f32,
            ]);
        }
        pts
    };

    let (q_min, q_max, q_centroid, _) = compute_aabb_and_centroid(reconstructed.iter().copied());
    let header_min = if fits_morton_21 { min_xyz } else { q_min };
    let header_max = [
        q_max[0].max(max_xyz[0]),
        q_max[1].max(max_xyz[1]),
        q_max[2].max(max_xyz[2]),
    ];

    wrap_pc01_frame(
        PointCloudMode::QuantizedMmXyz,
        flags,
        reconstructed.len(),
        resolution_mm,
        header_min,
        header_max,
        q_centroid,
        sha256_xyz_points(&reconstructed),
        &inner,
    )
}

/// Decode a `PC01` quantized-millimeter Morton-Z octree `[f32; 3]` XYZ point cloud.
pub fn decode_xyz_quantized_mm(encoded: &[u8]) -> Result<(PointCloudHeader, Vec<[f32; 3]>)> {
    let (hdr, inner) = unwrap_pc01_payload(encoded, PointCloudMode::QuantizedMmXyz)?;
    let n = hdr.point_count as usize;
    if !hdr.quant_step_mm.is_finite() || !(0.01..=100.0).contains(&hdr.quant_step_mm) {
        return Err(DbError::Codec(format!(
            "PC01 invalid quant_step_mm {}",
            hdr.quant_step_mm
        )));
    }
    let step_m = (hdr.quant_step_mm as f64) * 0.001_f64;
    if n == 0 {
        if !inner.is_empty() {
            return Err(DbError::Codec("PC01 non-empty quantized XYZ payload for 0 points".into()));
        }
        if sha256_xyz_points(&[]) != hdr.raw_sha256 {
            return Err(DbError::Corruption(
                "PC01 quantized XYZ SHA-256 mismatch on empty cloud".into(),
            ));
        }
        verify_quantized_aabb(&hdr, std::iter::empty(), step_m)?;
        return Ok((hdr, Vec::new()));
    }

    let mut pos = 0usize;
    let sub = read_u8(&inner, &mut pos)?;
    let coords = match sub {
        SUB_MORTON_XYZ_DELTA_QUANT => {
            decode_morton_sorted_xyz_deltas(&inner, &mut pos, n, hdr.min_xyz, step_m)?
        }
        SUB_MORTON_OCTREE_QUANT => {
            let remaining = inner.len().saturating_sub(pos);
            if remaining < n {
                return Err(DbError::Codec(
                    "PC01 truncated Morton XYZ octree payload for declared point_count".into(),
                ));
            }
            let mut morton = 0u64;
            let mut out = Vec::with_capacity(n.min(4096).min(remaining));
            for _ in 0..n {
                let dm = varint::decode_u64(&inner, &mut pos)?;
                morton = morton
                    .checked_add(dm)
                    .ok_or_else(|| DbError::Codec("PC01 Morton code overflow".into()))?;
                if (morton >> 63) != 0 {
                    return Err(DbError::Codec("PC01 invalid 63-bit Morton code".into()));
                }
                let (gx, gy, gz) = deinterleave_bits_21(morton);
                out.push([
                    (hdr.min_xyz[0] as f64 + (gx as f64) * step_m) as f32,
                    (hdr.min_xyz[1] as f64 + (gy as f64) * step_m) as f32,
                    (hdr.min_xyz[2] as f64 + (gz as f64) * step_m) as f32,
                ]);
            }
            out
        }
        SUB_UNSHIFTED_QUANT => {
            let remaining = inner.len().saturating_sub(pos);
            let min_wire = n.checked_mul(3).ok_or_else(|| {
                DbError::Codec("PC01 unshifted quantized XYZ minimum wire size overflow".into())
            })?;
            if remaining < min_wire {
                return Err(DbError::Codec(
                    "PC01 truncated unshifted quantized XYZ payload for declared point_count".into(),
                ));
            }
            let mut prev = [0i64; 3];
            let mut out = Vec::with_capacity(n.min(4096).min(remaining));
            for _ in 0..n {
                for slot in &mut prev {
                    let d = varint::decode_i64(&inner, &mut pos)?;
                    *slot = slot
                        .checked_add(d)
                        .ok_or_else(|| DbError::Codec("PC01 quantized delta overflow".into()))?;
                }
                out.push([
                    ((prev[0] as f64) * step_m) as f32,
                    ((prev[1] as f64) * step_m) as f32,
                    ((prev[2] as f64) * step_m) as f32,
                ]);
            }
            out
        }
        _ => return Err(DbError::Codec(format!("PC01 unknown quantized XYZ sub-codec {sub}"))),
    };

    if pos != inner.len() {
        return Err(DbError::Codec("PC01 trailing bytes in quantized XYZ payload".into()));
    }
    if sha256_xyz_points(&coords) != hdr.raw_sha256 {
        return Err(DbError::Corruption(
            "PC01 quantized XYZ SHA-256 verification failed".into(),
        ));
    }
    verify_quantized_aabb(&hdr, coords.iter().copied(), step_m)?;
    Ok((hdr, coords))
}

// ============================================================================
// 6. 3D Spatial Predicates & Header-Only Pruning Helpers
// ============================================================================

/// Returns `true` when 3D axis-aligned bounding box `[min, max]` overlaps/intersects
/// `[query_min, query_max]`. Used for `O(1)` `PC01` header-only spatial pruning.
///
/// Safely returns `false` on any `NaN` or inverted bounding box without panicking.
#[inline]
pub fn st_within_bbox(
    min: [f32; 3],
    max: [f32; 3],
    query_min: [f32; 3],
    query_max: [f32; 3],
) -> bool {
    for i in 0..3 {
        if !min[i].is_finite()
            || !max[i].is_finite()
            || !query_min[i].is_finite()
            || !query_max[i].is_finite()
        {
            return false;
        }
        if min[i] > max[i] || query_min[i] > query_max[i] {
            return false;
        }
        if max[i] < query_min[i] || min[i] > query_max[i] {
            return false;
        }
    }
    true
}

/// Returns `true` when a single 3D point lies inside `[query_min, query_max]` (inclusive).
#[inline]
pub fn point_within_bbox(point: [f32; 3], query_min: [f32; 3], query_max: [f32; 3]) -> bool {
    for i in 0..3 {
        if !point[i].is_finite() || !query_min[i].is_finite() || !query_max[i].is_finite() {
            return false;
        }
        if point[i] < query_min[i] || point[i] > query_max[i] {
            return false;
        }
    }
    true
}

/// Exact 3D Euclidean distance computed in `f64` precision.
/// Returns `f64::NAN` if any input coordinate is non-finite.
#[inline]
pub fn distance_3d(a: [f32; 3], b: [f32; 3]) -> f64 {
    if !a[0].is_finite()
        || !a[1].is_finite()
        || !a[2].is_finite()
        || !b[0].is_finite()
        || !b[1].is_finite()
        || !b[2].is_finite()
    {
        return f64::NAN;
    }
    let dx = (a[0] as f64) - (b[0] as f64);
    let dy = (a[1] as f64) - (b[1] as f64);
    let dz = (a[2] as f64) - (b[2] as f64);
    (dx * dx + dy * dy + dz * dz).sqrt()
}

/// Exact minimum Euclidean distance from `point` to 3D AABB `[min, max]` (`0.0` when inside).
/// Enables `O(1)` radius pruning directly from a `PC01` header without decompression.
#[inline]
pub fn min_distance_to_bbox(point: [f32; 3], min: [f32; 3], max: [f32; 3]) -> f64 {
    let mut sum_sq = 0.0f64;
    for i in 0..3 {
        if !point[i].is_finite() || !min[i].is_finite() || !max[i].is_finite() || min[i] > max[i] {
            return f64::INFINITY;
        }
        let p = point[i] as f64;
        let lo = min[i] as f64;
        let hi = max[i] as f64;
        let d = if p < lo {
            lo - p
        } else if p > hi {
            p - hi
        } else {
            0.0
        };
        sum_sq += d * d;
    }
    sum_sq.sqrt()
}

/// Return the indices of all `LidarPoint`s within Euclidean `radius_m` (inclusive) of `center`.
/// Safely skips `NaN`/`Inf` coordinates and returns empty on negative or `NaN` radius.
pub fn filter_points_within_radius(
    cloud: &[LidarPoint],
    center: [f32; 3],
    radius_m: f64,
) -> Vec<usize> {
    if !radius_m.is_finite()
        || radius_m < 0.0
        || !center[0].is_finite()
        || !center[1].is_finite()
        || !center[2].is_finite()
    {
        return Vec::new();
    }
    let r2 = radius_m * radius_m;
    let cx = center[0] as f64;
    let cy = center[1] as f64;
    let cz = center[2] as f64;
    let mut indices = Vec::new();
    for (i, p) in cloud.iter().enumerate() {
        if !p.x.is_finite() || !p.y.is_finite() || !p.z.is_finite() {
            continue;
        }
        let dx = (p.x as f64) - cx;
        let dy = (p.y as f64) - cy;
        let dz = (p.z as f64) - cz;
        if dx * dx + dy * dy + dz * dz <= r2 {
            indices.push(i);
        }
    }
    indices
}

/// Return the indices of all `[f32; 3]` points within Euclidean `radius_m` (inclusive) of `center`.
pub fn filter_xyz_within_radius(
    cloud: &[[f32; 3]],
    center: [f32; 3],
    radius_m: f64,
) -> Vec<usize> {
    if !radius_m.is_finite()
        || radius_m < 0.0
        || !center[0].is_finite()
        || !center[1].is_finite()
        || !center[2].is_finite()
    {
        return Vec::new();
    }
    let r2 = radius_m * radius_m;
    let cx = center[0] as f64;
    let cy = center[1] as f64;
    let cz = center[2] as f64;
    let mut indices = Vec::new();
    for (i, p) in cloud.iter().enumerate() {
        if !p[0].is_finite() || !p[1].is_finite() || !p[2].is_finite() {
            continue;
        }
        let dx = (p[0] as f64) - cx;
        let dy = (p[1] as f64) - cy;
        let dz = (p[2] as f64) - cz;
        if dx * dx + dy * dy + dz * dz <= r2 {
            indices.push(i);
        }
    }
    indices
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_lidar_sweep(rings: u8, az_steps: usize, quantized_mm: bool) -> Vec<LidarPoint> {
        let mut pts = Vec::with_capacity((rings as usize) * az_steps);
        for r in 0..rings {
            let el = -0.35_f64 + (r as f64 / rings.max(1) as f64) * 0.55_f64;
            let cos_el = el.cos();
            let sin_el = el.sin();
            for a in 0..az_steps {
                let az = (a as f64 / az_steps as f64) * std::f64::consts::TAU;
                // Realistic driving scene: road plane + building walls + vehicles
                let range = if sin_el < -0.05 {
                    (-1.8 / sin_el).min(45.0)
                } else {
                    18.0 + 4.0 * (az * 3.0).sin() + 0.5 * (r as f64 * 0.1).cos()
                };
                let mut x = (range * cos_el * az.cos()) as f32;
                let mut y = (range * cos_el * az.sin()) as f32;
                let mut z = (range * sin_el) as f32;
                if quantized_mm {
                    x = (x * 1000.0).round() / 1000.0;
                    y = (y * 1000.0).round() / 1000.0;
                    z = (z * 1000.0).round() / 1000.0;
                }
                pts.push(LidarPoint {
                    x,
                    y,
                    z,
                    intensity: (1200 + ((a * 3 + r as usize * 7) % 80)) as u16,
                    ring: r,
                    timestamp_offset_us: (a as u32) * 97 + (r as u32),
                });
            }
        }
        pts
    }

    #[test]
    fn test_morton_21bit_bijection() {
        for bit in 0..21u32 {
            let v = 1u32 << bit;
            assert_eq!(deinterleave_bits_21(interleave_bits_21(v, 0, 0)), (v, 0, 0));
            assert_eq!(deinterleave_bits_21(interleave_bits_21(0, v, 0)), (0, v, 0));
            assert_eq!(deinterleave_bits_21(interleave_bits_21(0, 0, v)), (0, 0, v));
            assert_eq!(deinterleave_bits_21(interleave_bits_21(v, v, v)), (v, v, v));
        }
        let max21 = (1u32 << 21) - 1;
        assert_eq!(
            deinterleave_bits_21(interleave_bits_21(max21, 123_456, 2_000_000)),
            (max21, 123_456, 2_000_000)
        );
    }

    #[test]
    fn test_pc01_lidar_bit_exact_quantized_and_continuous() {
        // 1. Millimeter-quantized LiDAR sweep (100% bit-exact lossless, >= 4x compression!)
        let q_pts = synthetic_lidar_sweep(64, 512, true);
        let raw_bytes = q_pts.len() * LidarPoint::RAW_BYTES;
        let enc = encode_lidar_lossless(&q_pts).unwrap();
        let ratio = raw_bytes as f64 / enc.len() as f64;
        assert!(
            ratio >= 4.0,
            "expected >=4x bit-exact compression on quantized LiDAR, got {ratio:.2}x ({raw_bytes} -> {})",
            enc.len()
        );
        let (hdr, dec) = decode_lidar_lossless(&enc).unwrap();
        assert_eq!(hdr.point_count as usize, q_pts.len());
        assert_eq!(hdr.raw_sha256, sha256_lidar_points(&q_pts));
        assert!(q_pts.iter().zip(dec.iter()).all(|(a, b)| a.bit_eq(b)));

        // 2. Continuous unquantized IEEE-754 sweep (100% bit-exact lossless!)
        let c_pts = synthetic_lidar_sweep(32, 256, false);
        let enc_c = encode_lidar_lossless(&c_pts).unwrap();
        let (hdr_c, dec_c) = decode_lidar_lossless(&enc_c).unwrap();
        assert_eq!(hdr_c.raw_sha256, sha256_lidar_points(&c_pts));
        assert!(c_pts.iter().zip(dec_c.iter()).all(|(a, b)| a.bit_eq(b)));
    }

    #[test]
    fn test_pc01_quantized_mm_octree_accuracy_and_ratio() {
        let pts = synthetic_lidar_sweep(64, 512, false);
        let raw_bytes = pts.len() * LidarPoint::RAW_BYTES;
        let enc = encode_quantized_mm(&pts, 1.0).unwrap();
        let ratio = raw_bytes as f64 / enc.len() as f64;
        assert!(
            ratio >= 8.0,
            "expected >=8x quantized-mm compression, got {ratio:.2}x ({raw_bytes} -> {})",
            enc.len()
        );
        let (hdr, dec) = decode_quantized_mm(&enc).unwrap();
        assert_eq!(dec.len(), pts.len());
        // Verify strictly bounded < 0.5mm per-axis accuracy on every point!
        for (orig, rec) in pts.iter().zip(dec.iter()) {
            assert!((orig.x - rec.x).abs() <= 0.000_51);
            assert!((orig.y - rec.y).abs() <= 0.000_51);
            assert!((orig.z - rec.z).abs() <= 0.000_51);
            assert_eq!(orig.intensity, rec.intensity);
            assert_eq!(orig.ring, rec.ring);
            assert_eq!(orig.timestamp_offset_us, rec.timestamp_offset_us);
        }
        // Check header AABB matches original within 1mm
        for a in 0..3 {
            assert!((hdr.min_xyz[a] - pts.iter().map(|p| [p.x, p.y, p.z][a]).fold(f32::INFINITY, f32::min)).abs() < 0.002);
        }

        // Also verify explicit Morton-Z octree mode sets PC01_FLAG_MORTON_SORTED and roundtrips cleanly
        let enc_m = encode_morton_octree_mm(&pts[..4096], 1.0).unwrap();
        let (hdr_m, dec_m) = decode_quantized_mm(&enc_m).unwrap();
        assert_ne!(hdr_m.flags & PC01_FLAG_MORTON_SORTED, 0);
        assert_eq!(dec_m.len(), 4096);
    }

    #[test]
    fn test_pc01_spatial_predicates_and_nan_safety() {
        assert!(st_within_bbox([0.0, 0.0, 0.0], [10.0, 10.0, 5.0], [5.0, 5.0, 2.0], [15.0, 15.0, 6.0]));
        assert!(!st_within_bbox([0.0, 0.0, 0.0], [4.0, 4.0, 4.0], [5.0, 5.0, 5.0], [10.0, 10.0, 10.0]));
        assert!(!st_within_bbox([f32::NAN, 0.0, 0.0], [1.0, 1.0, 1.0], [0.0, 0.0, 0.0], [2.0, 2.0, 2.0]));
        assert!((distance_3d([1.0, 2.0, 3.0], [4.0, 6.0, 3.0]) - 5.0).abs() < 1e-12);
        assert_eq!(min_distance_to_bbox([5.0, 5.0, 2.0], [0.0, 0.0, 0.0], [10.0, 10.0, 5.0]), 0.0);
        assert!((min_distance_to_bbox([13.0, 14.0, 5.0], [0.0, 0.0, 0.0], [10.0, 10.0, 5.0]) - 5.0).abs() < 1e-12);

        // NaN / Inf / -0.0 preservation in bit-exact mode
        let weird = vec![
            LidarPoint { x: -0.0, y: 0.0, z: f32::NAN, intensity: 1, ring: 0, timestamp_offset_us: 0 },
            LidarPoint { x: f32::INFINITY, y: f32::NEG_INFINITY, z: 1.5, intensity: 2, ring: 1, timestamp_offset_us: 10 },
            LidarPoint { x: 1.0, y: 2.0, z: 3.0, intensity: 3, ring: 0, timestamp_offset_us: 20 },
        ];
        let enc = encode_lidar_lossless(&weird).unwrap();
        let (hdr, dec) = decode_lidar_lossless(&enc).unwrap();
        assert_ne!(hdr.flags & PC01_FLAG_HAS_NON_FINITE, 0);
        assert_eq!(hdr.min_xyz, [1.0, 2.0, 3.0]);
        assert_eq!(hdr.max_xyz, [1.0, 2.0, 3.0]);
        assert!(weird.iter().zip(dec.iter()).all(|(a, b)| a.bit_eq(b)));
        assert_eq!(filter_points_within_radius(&dec, [1.0, 2.0, 3.0], 0.1), vec![2]);
    }
}
