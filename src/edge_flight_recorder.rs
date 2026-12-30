//! Shadow-Mode Edge Flight-Data-Recorder & Fleet Trigger Engine.
//!
//! 100% pure-Rust, zero-dependency, WASM-safe module engineered for autonomous vehicles
//! (8-camera rings + LiDAR + 100 Hz CAN + 1 kHz IMU), humanoid robots, drones, and
//! edge voice devices.
//!
//! # Architecture
//! 1. **Bounded Continuous Ring Buffer (`EdgeFlightRecorder`):**
//!    - Zero-copy `VecDeque<Arc<RecorderFrame>>` strictly enforcing BOTH `max_ring_bytes`
//!      and `max_ring_duration_ms` in `O(1)` amortized time so embedded SoCs never OOM.
//! 2. **Fleet Shadow-Mode Trigger Policy Engine (`TriggerPolicy`, `TriggerRule`, `TriggerCondition`):**
//!    - Versioned, BLAKE3-checksummed (and optionally HMAC-SHA256 fleet-signed) OTA policies
//!      with anti-rollback version guards, max nesting depth `8` DoS protection, per-rule
//!      cooldown, and hourly rate limiting.
//!    - Supports human steering/brake overrides, shadow-mode policy divergence streaks,
//!      speed-gated time-to-collision (TTC), edge voice barge-in bursts, arbitrary metric
//!      thresholds, and compound `AND`/`OR` trees.
//! 3. **Pre/Post Trigger Clip Capture & `TDFR` v1 Encrypted Container:**
//!    - Captures rolling `[t_trigger - pre_trigger_ms, t_trigger + post_trigger_ms]` clips,
//!      merging overlapping triggers with priority promotion and zero frame duplication.
//!    - Seals clips into `TDFR` v1 binary bundles with hardware-accelerated CRC32C, optional
//!      pure-Rust LZ4 compression, BLAKE3 content-addressed `clip_id`, and optional
//!      `XChaCha20-Poly1305` AEAD encryption (192-bit nonce, AAD-bound to
//!      `header || fleet_id || vehicle_or_node_id || clip_id`, zero plaintext leaks).
//! 4. **Bandwidth-Aware Priority Upload Queue (`UploadQueue`):**
//!    - Ordered by `(priority ASC, triggered_at_ms DESC, clip_id ASC)` with byte-budgeted
//!      draining (`drain_upload_batch`), idempotent `ack_uploaded(clip_id)`, duplicate
//!      rejection, and strict low-priority-first eviction so P0 safety clips are never
//!      displaced by noisy P3 telemetry.

#[cfg(not(target_arch = "wasm32"))]
mod persist;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codec::base64::hex_encode;
use crate::codec::lz4;
use crate::crypto::blake3::{self, Blake3Hasher};
use crate::crypto::crc32c::crc32c;
use crate::crypto::proofs::{
    DOMAIN_FLIGHT_TRIGGER_POLICY, HybridPqSignature, HybridPqSigningKey, HybridPqVerifyingKey,
};
use crate::crypto::xchacha20;
use crate::edge::Hash32Set;
use crate::error::Result;

/// `TDFR` v1 flight-data-recorder clip container magic bytes.
pub const TDFR_MAGIC: [u8; 4] = *b"TDFR";
/// `TDFR` binary format version.
pub const TDFR_VERSION: u16 = 1;
/// Fixed `TDFR` v1 header size in bytes:
/// `magic(4) + version(2) + flags(2) + clip_id(32) + triggered_at_ms(8) + priority(1) + reserved(3) + nonce(24) + body_len(4) = 80`.
pub const TDFR_HEADER_BYTES: usize = 80;
/// Trailing CRC32C checksum length in bytes.
pub const TDFR_TRAILER_BYTES: usize = 4;
/// Flag bit indicating `XChaCha20-Poly1305` AEAD encryption over the canonical clip payload.
pub const TDFR_FLAG_ENCRYPTED: u16 = 0x0001;
/// Flag bit indicating framed LZ4 compression of the canonical clip payload prior to encryption/sealing.
pub const TDFR_FLAG_LZ4: u16 = 0x0002;
/// Bitmask of all recognized `TDFR` v1 flags.
const TDFR_KNOWN_FLAGS: u16 = TDFR_FLAG_ENCRYPTED | TDFR_FLAG_LZ4;

/// Maximum nesting depth allowed in `TriggerCondition` trees (DoS guard).
pub const MAX_TRIGGER_CONDITION_DEPTH: usize = 8;
/// Maximum total AST nodes allowed in a single `TriggerCondition` tree (DoS guard).
pub const MAX_TRIGGER_CONDITION_NODES: usize = 256;
/// Maximum rules permitted in a single `TriggerPolicy`.
pub const MAX_POLICY_RULES: usize = 512;
/// Maximum UTF-8 byte length for fleet/vehicle/policy/rule/metric identifiers.
pub const MAX_IDENTIFIER_BYTES: usize = 256;
/// Hard safety ceiling on a single encoded/decoded `TDFR` clip bundle (128 MiB).
pub const MAX_CLIP_BUNDLE_BYTES: usize = 128 * 1024 * 1024;
/// Hard safety cap on decoded frame count per clip bundle.
pub const MAX_CLIP_FRAMES: usize = 500_000;
/// Hard safety cap on decoded trigger events per clip bundle.
pub const MAX_CLIP_TRIGGERS: usize = 1_024;
/// Hard safety cap on decoded metric entries per frame.
pub const MAX_FRAME_METRICS: usize = 256;
/// Default rolling ring buffer memory ceiling (64 MiB).
pub const DEFAULT_MAX_RING_BYTES: usize = 64 * 1024 * 1024;
/// Default rolling ring buffer duration window (60 seconds).
pub const DEFAULT_MAX_RING_DURATION_MS: i64 = 60_000;
/// Default maximum frozen clips held in the upload queue.
pub const DEFAULT_MAX_FROZEN_CLIPS: usize = 64;
/// Default maximum total bytes held in the upload queue (128 MiB).
pub const DEFAULT_MAX_UPLOAD_QUEUE_BYTES: usize = 128 * 1024 * 1024;
/// Maximum age (ms) of cached CAN bus `ego_speed_mps` used as fallback for TTC evaluation.
const CAN_SPEED_CACHE_TTL_MS: i64 = 250;
/// One hour in milliseconds for `max_clips_per_hour` sliding window.
const ONE_HOUR_MS: i64 = 3_600_000;
/// Maximum acknowledged clip IDs retained in memory for idempotent duplicate suppression.
const MAX_ACKED_CLIP_IDS: usize = 65_536;
/// Maximum in-flight clip IDs before pausing further drains.
const MAX_IN_FLIGHT_CLIP_IDS: usize = 65_536;
/// Minimum key length (bytes) required for HMAC-SHA256 fleet policy signatures.
pub const MIN_FLEET_SIGNING_KEY_BYTES: usize = 16;
/// Maximum entries retained in a per-node `VoiceBargeInBurst` sliding window.
const MAX_BARGE_IN_WINDOW_LEN: usize = 4_096;
/// Floor for the maximum number of concurrently armed pending clips.
const MIN_MAX_PENDING_CLIPS: usize = 16;
/// Initial preallocation clamp during untrusted wire decoding.
const MAX_WIRE_PREALLOC: usize = 4_096;
/// Fixed per-frame struct overhead accounted in ring memory budgeting.
const FRAME_BASE_OVERHEAD_BYTES: usize = 64;
/// Per-metric entry overhead accounted in ring memory budgeting.
const METRIC_ENTRY_OVERHEAD_BYTES: usize = 32;

static CLIP_NONCE_EPOCH: AtomicU64 = AtomicU64::new(1);

// ── Constant-Time Helpers ────────────────────────────────────────────────────────────────────────

#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

#[inline(never)]
fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

#[inline]
fn canonical_f64_bits(v: f64) -> u64 {
    if v == 0.0 {
        0.0f64.to_bits()
    } else {
        v.to_bits()
    }
}

// ── Encryption Key ───────────────────────────────────────────────────────────────────────────────

/// Heap-allocated, volatile-zeroized 256-bit `XChaCha20-Poly1305` key for on-vehicle clip encryption.
///
/// Key bytes are stored in a `Box<[u8; 32]>` so moves never scatter key material across stack frames,
/// `Debug` output is always `[REDACTED]`, equality checks are constant-time, and `Drop` performs
/// volatile zeroization via [`xchacha20::zeroize_bytes`].
pub struct EdgeEncryptionKey(Box<[u8; 32]>);

impl EdgeEncryptionKey {
    /// Wrap a raw 256-bit key, zeroizing the caller's stack copy immediately.
    pub fn from_bytes(mut key: [u8; 32]) -> Self {
        let boxed = Box::new(key);
        xchacha20::zeroize_bytes(&mut key);
        Self(boxed)
    }

    /// Decode a 64-character hexadecimal 256-bit key.
    pub fn from_hex(hex: &str) -> Result<Self> {
        let key = xchacha20::parse_key_hex_32(hex.as_bytes())?;
        Ok(Self::from_bytes(key))
    }

    /// Derive a 256-bit key from `(passphrase, salt)` using PBKDF2-HMAC-SHA256
    /// (`rounds == 0` selects `DEFAULT_KDF_ROUNDS`; lower values are raised to `MIN_KDF_ROUNDS`,
    /// the 600,000-round OWASP minimum). Rejects an empty passphrase or a salt under 16 bytes.
    pub fn from_passphrase(passphrase: &[u8], salt: &[u8], rounds: u32) -> Result<Self> {
        if passphrase.is_empty() {
            return Err(crate::edge::inv_arg("encryption passphrase must not be empty"));
        }
        if salt.len() < xchacha20::MIN_KDF_SALT_LEN {
            return Err(crate::edge::inv_arg(
                "encryption KDF salt must be at least 16 bytes",
            ));
        }
        let derived = xchacha20::derive_edge_key_from_passphrase(passphrase, salt, rounds);
        Ok(Self::from_bytes(derived))
    }

    /// Borrow the underlying 256-bit key bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Clone for EdgeEncryptionKey {
    fn clone(&self) -> Self {
        Self(Box::new(*self.0))
    }
}

impl PartialEq for EdgeEncryptionKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_32(&self.0, &other.0)
    }
}

impl Eq for EdgeEncryptionKey {}

impl fmt::Debug for EdgeEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EdgeEncryptionKey([REDACTED])")
    }
}

impl Drop for EdgeEncryptionKey {
    fn drop(&mut self) {
        xchacha20::zeroize_bytes(self.0.as_mut());
    }
}

// ── Configuration & Sensor Frames ────────────────────────────────────────────────────────────────

/// Configuration for [`EdgeFlightRecorder`].
#[derive(Debug, Clone)]
pub struct FlightRecorderConfig {
    /// Unique vehicle VIN, robot serial, drone ID, or edge device node ID.
    pub vehicle_or_node_id: String,
    /// Fleet or tenant identifier bound into `TDFR` v1 AEAD AAD.
    pub fleet_id: String,
    /// Strict RAM ceiling for the rolling ring buffer in bytes (never exceeded).
    pub max_ring_bytes: usize,
    /// Strict rolling retention horizon in milliseconds (`newest_ts - oldest_ts <= max_ring_duration_ms`).
    pub max_ring_duration_ms: i64,
    /// Maximum number of frozen clips retained in the priority upload queue.
    pub max_frozen_clips: usize,
    /// Strict byte ceiling for the priority upload queue.
    pub max_upload_queue_bytes: usize,
    /// Optional 256-bit `XChaCha20-Poly1305` key. When `Some`, every frozen clip is encrypted at rest
    /// inside a `TDFR` v1 container with zero plaintext leakage.
    pub encryption_key: Option<EdgeEncryptionKey>,
    /// Enable framed pure-Rust LZ4 compression inside `TDFR` v1 clip bundles (default `true`).
    pub compress_clips: bool,
}

impl Default for FlightRecorderConfig {
    fn default() -> Self {
        Self {
            vehicle_or_node_id: "node-0".to_string(),
            fleet_id: "default-fleet".to_string(),
            max_ring_bytes: DEFAULT_MAX_RING_BYTES,
            max_ring_duration_ms: DEFAULT_MAX_RING_DURATION_MS,
            max_frozen_clips: DEFAULT_MAX_FROZEN_CLIPS,
            max_upload_queue_bytes: DEFAULT_MAX_UPLOAD_QUEUE_BYTES,
            encryption_key: None,
            compress_clips: true,
        }
    }
}

impl FlightRecorderConfig {
    /// Validate all configuration guardrails before constructing a recorder.
    pub fn validate(&self) -> Result<()> {
        validate_ident("vehicle_or_node_id", &self.vehicle_or_node_id)?;
        validate_ident("fleet_id", &self.fleet_id)?;
        if self.max_ring_bytes == 0
            || self.max_ring_duration_ms <= 0
            || self.max_frozen_clips == 0
            || self.max_upload_queue_bytes == 0
        {
            return Err(crate::edge::inv_arg("FlightRecorderConfig limits must be > 0"));
        }
        Ok(())
    }
}

fn validate_ident(_field: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(crate::edge::inv_arg("identifier must not be empty"));
    }
    if value.len() > MAX_IDENTIFIER_BYTES {
        return Err(crate::edge::inv_arg("identifier exceeds maximum length"));
    }
    Ok(())
}

/// Sensor / control-loop modality of a [`RecorderFrame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FrameModality {
    /// Surround camera stream (e.g., `Camera(0)..=Camera(7)` for an 8-camera surround ring).
    Camera(u8),
    /// 3D LiDAR point-cloud sweep.
    Lidar,
    /// Vehicle CAN / FlexRay actuator & chassis bus frame (e.g., 100 Hz).
    CanBus,
    /// Inertial Measurement Unit sample (e.g., 1 kHz).
    Imu,
    /// Raw or encoded microphone / cabin audio frame.
    Audio,
    /// Production motion-planner trajectory / control command.
    PlannerAction,
    /// Candidate shadow-mode neural policy output evaluated alongside production.
    ShadowPolicyOutput,
    /// Edge voice assistant turn / barge-in / ASR event.
    VoiceTurn,
}

impl FrameModality {
    fn wire_pair(self) -> (u8, u8) {
        match self {
            FrameModality::Camera(cam_id) => (0, cam_id),
            FrameModality::Lidar => (1, 0),
            FrameModality::CanBus => (2, 0),
            FrameModality::Imu => (3, 0),
            FrameModality::Audio => (4, 0),
            FrameModality::PlannerAction => (5, 0),
            FrameModality::ShadowPolicyOutput => (6, 0),
            FrameModality::VoiceTurn => (7, 0),
        }
    }

    fn from_wire_pair(tag: u8, sub: u8) -> Result<Self> {
        match (tag, sub) {
            (0, cam_id) => Ok(FrameModality::Camera(cam_id)),
            (1, 0) => Ok(FrameModality::Lidar),
            (2, 0) => Ok(FrameModality::CanBus),
            (3, 0) => Ok(FrameModality::Imu),
            (4, 0) => Ok(FrameModality::Audio),
            (5, 0) => Ok(FrameModality::PlannerAction),
            (6, 0) => Ok(FrameModality::ShadowPolicyOutput),
            (7, 0) => Ok(FrameModality::VoiceTurn),
            _ => Err(crate::edge::corrupt("invalid FrameModality wire tag")),
        }
    }
}

/// Single multimodal telemetry frame ingested into [`EdgeFlightRecorder`].
#[derive(Debug, Clone, PartialEq)]
pub struct RecorderFrame {
    /// Event timestamp in milliseconds (vehicle monotonic or UTC epoch clock).
    pub timestamp_ms: i64,
    /// Sensor or policy modality.
    pub modality: FrameModality,
    /// Opaque raw or pre-encoded sensor payload (H.265 NAL, LiDAR packet, CAN bytes, PCM, etc.).
    pub payload: Vec<u8>,
    /// Inline numeric telemetry metrics evaluated by the trigger engine (e.g., `ttc_s`,
    /// `steering_override`, `brake_override`, `shadow_l2_divergence`, `barge_in_ms`,
    /// `hallucination_score`, `ego_speed_mps`).
    pub metrics: BTreeMap<String, f64>,
}

impl RecorderFrame {
    /// Create a new frame with no inline metrics.
    pub fn new(timestamp_ms: i64, modality: FrameModality, payload: Vec<u8>) -> Self {
        Self {
            timestamp_ms,
            modality,
            payload,
            metrics: BTreeMap::new(),
        }
    }

    /// Builder helper to attach a single inline telemetry metric.
    pub fn with_metric(mut self, key: impl Into<String>, value: f64) -> Self {
        self.metrics.insert(key.into(), value);
        self
    }

    /// Builder helper to attach a map of telemetry metrics.
    pub fn with_metrics(mut self, metrics: BTreeMap<String, f64>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Deterministic memory footprint estimate used for strict ring-buffer byte budgeting.
    #[inline]
    pub fn estimated_bytes(&self) -> usize {
        let mut total = FRAME_BASE_OVERHEAD_BYTES.saturating_add(self.payload.len());
        for key in self.metrics.keys() {
            total = total
                .saturating_add(METRIC_ENTRY_OVERHEAD_BYTES)
                .saturating_add(key.len());
        }
        total
    }
}

// ── Fleet Trigger Policy & Conditions ────────────────────────────────────────────────────────────

/// Comparison operator for [`TriggerCondition::MetricThreshold`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThresholdOp {
    /// `actual > value`
    Gt,
    /// `actual >= value`
    Ge,
    /// `actual < value`
    Lt,
    /// `actual <= value`
    Le,
    /// `actual == value`
    Eq,
    /// `actual != value`
    Ne,
}

impl ThresholdOp {
    #[inline]
    fn eval(self, actual: f64, threshold: f64) -> bool {
        if !actual.is_finite() || !threshold.is_finite() {
            return false;
        }
        match self {
            ThresholdOp::Gt => actual > threshold,
            ThresholdOp::Ge => actual >= threshold,
            ThresholdOp::Lt => actual < threshold,
            ThresholdOp::Le => actual <= threshold,
            ThresholdOp::Eq => actual == threshold,
            ThresholdOp::Ne => actual != threshold,
        }
    }

    #[inline]
    fn wire_tag(self) -> u8 {
        match self {
            ThresholdOp::Gt => 0,
            ThresholdOp::Ge => 1,
            ThresholdOp::Lt => 2,
            ThresholdOp::Le => 3,
            ThresholdOp::Eq => 4,
            ThresholdOp::Ne => 5,
        }
    }
}

/// Declarative fleet trigger condition evaluated inline on every ingested [`RecorderFrame`].
#[derive(Debug, Clone, PartialEq)]
pub enum TriggerCondition {
    /// Human steering override: `|steering_override| >= min_torque_nm` (fallback key `steering_torque_nm`).
    HumanSteeringOverride { min_torque_nm: f64 },
    /// Human brake override: `brake_override >= min_decel_mps2` (fallback key `brake_decel_mps2`).
    HumanBrakeOverride { min_decel_mps2: f64 },
    /// Shadow mode: production vs shadow neural network `shadow_l2_divergence >= min_l2`
    /// sustained for `consecutive_frames` consecutive shadow-policy frames (interleaved raw sensor
    /// frames without `shadow_l2_divergence` preserve the streak).
    ShadowPolicyDivergence {
        min_l2: f64,
        consecutive_frames: u32,
    },
    /// Forward collision warning: `0 <= ttc_s <= max_ttc_s` AND `ego_speed_mps >= min_ego_speed_mps`
    /// (uses frame's `ego_speed_mps` or fresh `CanBus` speed within 250 ms).
    TimeToCollisionBelow {
        max_ttc_s: f64,
        min_ego_speed_mps: f64,
    },
    /// Edge voice barge-in burst: at least `count_in_window` frames with `barge_in_ms > 0`
    /// (or `barge_in > 0`) inside a rolling `window_ms` window.
    VoiceBargeInBurst { count_in_window: u32, window_ms: i64 },
    /// Generic numeric metric threshold check on `frame.metrics[metric]`.
    MetricThreshold {
        metric: String,
        op: ThresholdOp,
        value: f64,
    },
    /// Logical conjunction of child conditions (max nesting depth [`MAX_TRIGGER_CONDITION_DEPTH`]).
    CompoundAnd(Vec<TriggerCondition>),
    /// Logical disjunction of child conditions (max nesting depth [`MAX_TRIGGER_CONDITION_DEPTH`]).
    CompoundOr(Vec<TriggerCondition>),
}

impl TriggerCondition {
    /// Compute maximum tree depth (leaf = `1`, compound = `1 + max(child.depth())`).
    pub fn depth(&self) -> usize {
        match self {
            TriggerCondition::CompoundAnd(children) | TriggerCondition::CompoundOr(children) => {
                1 + children.iter().map(Self::depth).max().unwrap_or(0)
            }
            _ => 1,
        }
    }

    /// Validate condition semantics and DoS guardrails (nesting depth `<= 8`, finite thresholds,
    /// non-empty compound lists, bounded AST node count).
    pub fn validate(&self) -> Result<()> {
        let mut total_nodes = 0usize;
        self.validate_inner(1, &mut total_nodes)
    }

    fn validate_inner(&self, depth: usize, total_nodes: &mut usize) -> Result<()> {
        if depth > MAX_TRIGGER_CONDITION_DEPTH {
            return Err(crate::edge::inv_arg(
                "trigger condition nesting depth exceeds maximum",
            ));
        }
        *total_nodes = total_nodes.saturating_add(1);
        if *total_nodes > MAX_TRIGGER_CONDITION_NODES {
            return Err(crate::edge::inv_arg(
                "trigger condition exceeds maximum AST nodes",
            ));
        }
        match self {
            TriggerCondition::HumanSteeringOverride { min_torque_nm } => {
                if !min_torque_nm.is_finite() || *min_torque_nm < 0.0 {
                    return Err(crate::edge::inv_arg("min_torque_nm must be finite >= 0"));
                }
            }
            TriggerCondition::HumanBrakeOverride { min_decel_mps2 } => {
                if !min_decel_mps2.is_finite() || *min_decel_mps2 < 0.0 {
                    return Err(crate::edge::inv_arg("min_decel_mps2 must be finite >= 0"));
                }
            }
            TriggerCondition::ShadowPolicyDivergence {
                min_l2,
                consecutive_frames,
            } => {
                if !min_l2.is_finite() || *min_l2 < 0.0 || *consecutive_frames == 0 {
                    return Err(crate::edge::inv_arg("invalid ShadowPolicyDivergence"));
                }
            }
            TriggerCondition::TimeToCollisionBelow {
                max_ttc_s,
                min_ego_speed_mps,
            } => {
                if !max_ttc_s.is_finite()
                    || *max_ttc_s < 0.0
                    || !min_ego_speed_mps.is_finite()
                    || *min_ego_speed_mps < 0.0
                {
                    return Err(crate::edge::inv_arg("invalid TimeToCollisionBelow"));
                }
            }
            TriggerCondition::VoiceBargeInBurst {
                count_in_window,
                window_ms,
            } => {
                if *count_in_window == 0 || *count_in_window as usize > MAX_BARGE_IN_WINDOW_LEN {
                    return Err(crate::edge::inv_arg(
                        "VoiceBargeInBurst.count_in_window out of bounds",
                    ));
                }
                if *window_ms <= 0 || *window_ms > ONE_HOUR_MS {
                    return Err(crate::edge::inv_arg(
                        "VoiceBargeInBurst.window_ms must be in 1..=3_600_000",
                    ));
                }
            }
            TriggerCondition::MetricThreshold { metric, value, .. } => {
                validate_ident("metric", metric)?;
                if !value.is_finite() {
                    return Err(crate::edge::inv_arg("MetricThreshold.value must be finite"));
                }
            }
            TriggerCondition::CompoundAnd(children) | TriggerCondition::CompoundOr(children) => {
                if children.is_empty() {
                    return Err(crate::edge::inv_arg("compound trigger condition is empty"));
                }
                for child in children {
                    child.validate_inner(depth + 1, total_nodes)?;
                }
            }
        }
        Ok(())
    }

    fn write_canonical(&self, write: &mut dyn FnMut(&[u8])) {
        match self {
            TriggerCondition::HumanSteeringOverride { min_torque_nm } => {
                write(&[1]);
                write(&canonical_f64_bits(*min_torque_nm).to_le_bytes());
            }
            TriggerCondition::HumanBrakeOverride { min_decel_mps2 } => {
                write(&[2]);
                write(&canonical_f64_bits(*min_decel_mps2).to_le_bytes());
            }
            TriggerCondition::ShadowPolicyDivergence {
                min_l2,
                consecutive_frames,
            } => {
                write(&[3]);
                write(&canonical_f64_bits(*min_l2).to_le_bytes());
                write(&consecutive_frames.to_le_bytes());
            }
            TriggerCondition::TimeToCollisionBelow {
                max_ttc_s,
                min_ego_speed_mps,
            } => {
                write(&[4]);
                write(&canonical_f64_bits(*max_ttc_s).to_le_bytes());
                write(&canonical_f64_bits(*min_ego_speed_mps).to_le_bytes());
            }
            TriggerCondition::VoiceBargeInBurst {
                count_in_window,
                window_ms,
            } => {
                write(&[5]);
                write(&count_in_window.to_le_bytes());
                write(&window_ms.to_le_bytes());
            }
            TriggerCondition::MetricThreshold { metric, op, value } => {
                write(&[6]);
                write(&(metric.len() as u32).to_le_bytes());
                write(metric.as_bytes());
                write(&[op.wire_tag()]);
                write(&canonical_f64_bits(*value).to_le_bytes());
            }
            TriggerCondition::CompoundAnd(children) => {
                write(&[7]);
                write(&(children.len() as u32).to_le_bytes());
                for c in children {
                    c.write_canonical(write);
                }
            }
            TriggerCondition::CompoundOr(children) => {
                write(&[8]);
                write(&(children.len() as u32).to_le_bytes());
                for c in children {
                    c.write_canonical(write);
                }
            }
        }
    }
}

/// Individual fleet trigger rule with priority, pre/post capture window, cooldown, and hourly rate cap.
#[derive(Debug, Clone, PartialEq)]
pub struct TriggerRule {
    /// Unique identifier within a [`TriggerPolicy`].
    pub rule_id: String,
    /// Condition tree evaluated inline on incoming frames.
    pub condition: TriggerCondition,
    /// Priority class (`0` = critical safety P0 .. `255` = lowest telemetry).
    pub priority: u8,
    /// Pre-trigger rolling history to freeze before `t_trigger` (milliseconds).
    pub pre_trigger_ms: i64,
    /// Post-trigger capture horizon after `t_trigger` (milliseconds).
    pub post_trigger_ms: i64,
    /// Minimum cooldown between consecutive firings of this rule (milliseconds).
    pub cooldown_ms: i64,
    /// Maximum triggers allowed per sliding 1-hour window (`0` silences the rule).
    pub max_clips_per_hour: u32,
}

impl TriggerRule {
    /// Validate rule fields and nested condition AST.
    pub fn validate(&self) -> Result<()> {
        validate_ident("rule_id", &self.rule_id)?;
        self.condition.validate()?;
        if self.pre_trigger_ms < 0 || self.post_trigger_ms < 0 || self.cooldown_ms < 0 {
            return Err(crate::edge::inv_arg("TriggerRule durations must be >= 0"));
        }
        Ok(())
    }

    fn write_canonical(&self, write: &mut dyn FnMut(&[u8])) {
        write(&(self.rule_id.len() as u32).to_le_bytes());
        write(self.rule_id.as_bytes());
        self.condition.write_canonical(write);
        write(&[self.priority]);
        write(&self.pre_trigger_ms.to_le_bytes());
        write(&self.post_trigger_ms.to_le_bytes());
        write(&self.cooldown_ms.to_le_bytes());
        write(&self.max_clips_per_hour.to_le_bytes());
    }
}

/// Authentication mode for verifying OTA fleet [`TriggerPolicy`] deployments on edge devices.
///
/// - [`PolicyAuthMode::HybridPqPublicKey`]: Asymmetric Hybrid Post-Quantum (`ML-DSA-65 + Ed25519`)
///   verification using ONLY a baked-in public verifying key. A compromised edge vehicle/robot
///   holding only the public key CANNOT forge signed fleet OTA policies!
/// - [`PolicyAuthMode::HmacSharedSecret`]: Backward-compatible symmetric HMAC-SHA256 shared key
///   (minimum 16 bytes), volatile-zeroized on `Drop`.
pub enum PolicyAuthMode {
    HmacSharedSecret(Vec<u8>),
    HybridPqPublicKey(HybridPqVerifyingKey),
}

impl Clone for PolicyAuthMode {
    fn clone(&self) -> Self {
        match self {
            Self::HmacSharedSecret(k) => Self::HmacSharedSecret(k.clone()),
            Self::HybridPqPublicKey(vk) => Self::HybridPqPublicKey(vk.clone()),
        }
    }
}

impl Drop for PolicyAuthMode {
    fn drop(&mut self) {
        if let Self::HmacSharedSecret(k) = self {
            xchacha20::zeroize_bytes(k);
        }
    }
}

impl fmt::Debug for PolicyAuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HmacSharedSecret(_) => f.write_str("PolicyAuthMode::HmacSharedSecret([REDACTED])"),
            Self::HybridPqPublicKey(vk) => f
                .debug_tuple("PolicyAuthMode::HybridPqPublicKey")
                .field(&vk.key_id())
                .finish(),
        }
    }
}

/// Versioned, BLAKE3-checksummed (and optionally HMAC-SHA256 or Hybrid PQ asymmetric signed)
/// fleet trigger policy.
#[derive(Debug, Clone, PartialEq)]
pub struct TriggerPolicy {
    pub policy_id: String,
    /// Optional fleet binding (`""` matches any fleet for backward compatibility; non-empty MUST
    /// match `FlightRecorderConfig.fleet_id`). Bound into both `policy_hash` and signatures.
    pub fleet_id: String,
    pub version: u64,
    pub rules: Vec<TriggerRule>,
    /// Canonical BLAKE3 checksum over `(policy_id, fleet_id, version, rules)`.
    pub policy_hash: [u8; 32],
    /// Optional legacy HMAC-SHA256 fleet control-plane signature over `(policy_hash, fleet_id)`.
    pub fleet_signature: Option<[u8; 32]>,
    /// Optional asymmetric Hybrid Post-Quantum (`ML-DSA-65 + Ed25519`) OTA signature over
    /// `(policy_hash, fleet_id)` verifiable with a baked-in public key only.
    pub hybrid_pq_signature: Option<HybridPqSignature>,
    /// BLAKE3-256 fingerprint (`key_id`) of the [`HybridPqVerifyingKey`] that issued `hybrid_pq_signature`.
    pub signer_key_id: Option<String>,
}

impl TriggerPolicy {
    /// Construct and validate a new versioned `TriggerPolicy`, computing its canonical BLAKE3 `policy_hash`.
    pub fn new(
        policy_id: impl Into<String>,
        version: u64,
        rules: Vec<TriggerRule>,
    ) -> Result<Self> {
        Self::new_for_fleet(policy_id, String::new(), version, rules)
    }

    /// Construct and validate a fleet-bound versioned `TriggerPolicy`.
    pub fn new_for_fleet(
        policy_id: impl Into<String>,
        fleet_id: impl Into<String>,
        version: u64,
        rules: Vec<TriggerRule>,
    ) -> Result<Self> {
        let mut policy = Self {
            policy_id: policy_id.into(),
            fleet_id: fleet_id.into(),
            version,
            rules,
            policy_hash: [0u8; 32],
            fleet_signature: None,
            hybrid_pq_signature: None,
            signer_key_id: None,
        };
        policy.validate_structure()?;
        policy.policy_hash = policy.compute_hash();
        Ok(policy)
    }

    /// Bind this policy to `fleet_id`, recomputing `policy_hash` and clearing any stale signature.
    pub fn with_fleet_id(mut self, fleet_id: impl Into<String>) -> Result<Self> {
        self.fleet_id = fleet_id.into();
        self.validate_structure()?;
        self.policy_hash = self.compute_hash();
        self.fleet_signature = None;
        self.hybrid_pq_signature = None;
        self.signer_key_id = None;
        Ok(self)
    }

    /// Compute the deterministic canonical BLAKE3 digest over `(policy_id, fleet_id, version, rules)`.
    pub fn compute_hash(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb-flight-trigger-policy-v1\0");
        h.update(&(self.policy_id.len() as u32).to_le_bytes());
        h.update(self.policy_id.as_bytes());
        h.update(&(self.fleet_id.len() as u32).to_le_bytes());
        h.update(self.fleet_id.as_bytes());
        h.update(&self.version.to_le_bytes());
        h.update(&(self.rules.len() as u32).to_le_bytes());
        for rule in &self.rules {
            rule.write_canonical(&mut |bytes| h.update(bytes));
        }
        h.finalize()
    }

    fn build_sig_message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(68 + self.fleet_id.len());
        msg.extend_from_slice(b"trajectdb-fleet-policy-sig-v1\0");
        msg.extend_from_slice(&self.policy_hash);
        msg.extend_from_slice(&(self.fleet_id.len() as u32).to_le_bytes());
        msg.extend_from_slice(self.fleet_id.as_bytes());
        msg
    }

    /// Attach an HMAC-SHA256 fleet control-plane signature over `(policy_hash, fleet_id)`.
    /// Rejects keys shorter than [`MIN_FLEET_SIGNING_KEY_BYTES`] (16 bytes).
    pub fn sign(&mut self, fleet_signing_key: &[u8]) -> Result<()> {
        if fleet_signing_key.len() < MIN_FLEET_SIGNING_KEY_BYTES {
            return Err(crate::edge::inv_arg(
                "fleet_signing_key must be at least 16 bytes",
            ));
        }
        let msg = self.build_sig_message();
        self.fleet_signature = Some(blake3::hmac_sha256(fleet_signing_key, &msg));
        Ok(())
    }

    /// Verify structural rules, DoS guardrails, and canonical BLAKE3 `policy_hash`.
    pub fn verify_integrity(&self) -> Result<()> {
        self.validate_structure()?;
        let expected = self.compute_hash();
        if !ct_eq_32(&expected, &self.policy_hash) {
            return Err(crate::edge::corrupt(
                "TriggerPolicy BLAKE3 policy_hash mismatch (tampered or corrupt policy)",
            ));
        }
        Ok(())
    }

    /// Verify both integrity and the HMAC-SHA256 fleet control-plane signature.
    /// Fails closed on keys shorter than [`MIN_FLEET_SIGNING_KEY_BYTES`] (16 bytes).
    pub fn verify_signature(&self, fleet_signing_key: &[u8]) -> Result<()> {
        if fleet_signing_key.len() < MIN_FLEET_SIGNING_KEY_BYTES {
            return Err(crate::edge::perm_denied(
                "fleet_signing_key must be at least 16 bytes",
            ));
        }
        self.verify_integrity()?;
        let sig = self.fleet_signature.ok_or_else(|| {
            crate::edge::perm_denied("TriggerPolicy is missing required fleet_signature")
        })?;
        let msg = self.build_sig_message();
        let expected = blake3::hmac_sha256(fleet_signing_key, &msg);
        if !ct_eq_32(&expected, &sig) {
            return Err(crate::edge::perm_denied(
                "TriggerPolicy fleet_signature verification failed",
            ));
        }
        Ok(())
    }

    /// Attach an asymmetric Hybrid Post-Quantum (`ML-DSA-65 + Ed25519`) control-plane signature
    /// over `(policy_hash, fleet_id)` so edge devices can verify OTA updates using ONLY a baked-in
    /// public [`HybridPqVerifyingKey`].
    pub fn sign_hybrid_pq(&mut self, signing_key: &HybridPqSigningKey) -> Result<()> {
        self.verify_integrity()?;
        let msg = self.build_sig_message();
        let sig = signing_key.sign(DOMAIN_FLIGHT_TRIGGER_POLICY, &msg)?;
        self.hybrid_pq_signature = Some(sig);
        self.signer_key_id = Some(signing_key.key_id());
        Ok(())
    }

    /// Verify policy integrity AND its asymmetric Hybrid Post-Quantum (`ML-DSA-65 + Ed25519`)
    /// signature against a public [`HybridPqVerifyingKey`] (fail closed if missing, key_id
    /// mismatched, or either Ed25519 or ML-DSA-65 verification fails!).
    pub fn verify_hybrid_pq_signature(&self, verifying_key: &HybridPqVerifyingKey) -> Result<()> {
        self.verify_integrity()?;
        let sig = self.hybrid_pq_signature.as_ref().ok_or_else(|| {
            crate::edge::perm_denied("TriggerPolicy is missing required hybrid_pq_signature")
        })?;
        let expected_kid = verifying_key.key_id();
        if self.signer_key_id.as_deref() != Some(expected_kid.as_str()) {
            return Err(crate::edge::perm_denied(
                "TriggerPolicy signer_key_id does not match pinned HybridPqVerifyingKey",
            ));
        }
        let msg = self.build_sig_message();
        if !verifying_key.verify(DOMAIN_FLIGHT_TRIGGER_POLICY, &msg, sig) {
            return Err(crate::edge::perm_denied(
                "TriggerPolicy hybrid PQ (ML-DSA-65 + Ed25519) signature verification failed",
            ));
        }
        Ok(())
    }

    /// Verify this policy under the configured [`PolicyAuthMode`] (asymmetric Hybrid PQ public key
    /// or legacy HMAC-SHA256 shared secret).
    pub fn verify_auth(&self, auth: &PolicyAuthMode) -> Result<()> {
        match auth {
            PolicyAuthMode::HmacSharedSecret(secret) => self.verify_signature(secret),
            PolicyAuthMode::HybridPqPublicKey(vk) => self.verify_hybrid_pq_signature(vk),
        }
    }

    fn validate_structure(&self) -> Result<()> {
        validate_ident("policy_id", &self.policy_id)?;
        if self.fleet_id.len() > MAX_IDENTIFIER_BYTES {
            return Err(crate::edge::inv_arg("fleet_id exceeds maximum length"));
        }
        if self.version == 0 {
            return Err(crate::edge::inv_arg("TriggerPolicy.version must be >= 1"));
        }
        if self.rules.len() > MAX_POLICY_RULES {
            return Err(crate::edge::inv_arg("TriggerPolicy exceeds maximum rules"));
        }
        let mut seen_ids: Vec<&str> = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            rule.validate()?;
            let rid = rule.rule_id.as_str();
            match seen_ids.binary_search(&rid) {
                Ok(_) => return Err(crate::edge::inv_arg("duplicate rule_id in TriggerPolicy")),
                Err(pos) => seen_ids.insert(pos, rid),
            }
        }
        Ok(())
    }
}

/// Summary returned when hot-deploying a [`TriggerPolicy`] onto [`EdgeFlightRecorder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDeploymentSummary {
    pub policy_id: String,
    pub previous_version: Option<u64>,
    pub new_version: u64,
    pub policy_hash: [u8; 32],
    pub rule_count: usize,
}

/// Audit event emitted whenever a [`TriggerRule`] fires during [`EdgeFlightRecorder::ingest_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerEvent {
    pub rule_id: String,
    pub policy_id: String,
    pub policy_version: u64,
    pub priority: u8,
    pub triggered_at_ms: i64,
    pub pre_trigger_ms: i64,
    pub post_trigger_ms: i64,
    /// `true` if this trigger merged into an already-armed overlapping post-trigger clip.
    pub merged_into_active_clip: bool,
}

// ── Frozen Clip & Decoded Clip Bundle (`TDFR` v1) ────────────────────────────────────────────────

/// Sealed, BLAKE3-addressed frozen clip ready for priority cloud upload.
///
/// When `encrypted == true`, `sealed_bytes` is a `TDFR` v1 `XChaCha20-Poly1305` authenticated
/// container with unique 192-bit nonce and zero plaintext leakage of sensor payloads, metrics,
/// fleet/vehicle IDs, or trigger rule metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenClip {
    pub clip_id: [u8; 32],
    pub fleet_id: String,
    pub vehicle_or_node_id: String,
    pub policy_id: String,
    pub policy_version: u64,
    pub primary_rule_id: String,
    pub trigger_rule_ids: Vec<String>,
    pub priority: u8,
    pub triggered_at_ms: i64,
    pub window_start_ms: i64,
    pub window_end_ms: i64,
    pub frame_count: usize,
    pub raw_payload_bytes: usize,
    pub encrypted: bool,
    pub compressed: bool,
    /// Complete `TDFR` v1 binary wire container (`header || body || crc32c`).
    pub sealed_bytes: Vec<u8>,
}

impl FrozenClip {
    /// Wire size of the sealed `TDFR` v1 container in bytes.
    #[inline]
    pub fn sealed_len(&self) -> usize {
        self.sealed_bytes.len()
    }

    /// Lowercase hexadecimal representation of the 32-byte BLAKE3 `clip_id`.
    pub fn clip_id_hex(&self) -> String {
        hex_encode(&self.clip_id)
    }

    /// Verify, decrypt (if encrypted), decompress, and decode this clip back into a [`ClipBundle`].
    pub fn decode(&self, key: Option<&EdgeEncryptionKey>) -> Result<ClipBundle> {
        decode_clip_bundle(&self.sealed_bytes, &self.fleet_id, &self.vehicle_or_node_id, key)
    }
}

/// Full decoded representation of a `TDFR` v1 flight-data-recorder clip bundle.
#[derive(Debug, Clone, PartialEq)]
pub struct ClipBundle {
    /// BLAKE3 content address (`[0u8; 32]` auto-computed during [`encode_clip_bundle`]).
    pub clip_id: [u8; 32],
    pub fleet_id: String,
    pub vehicle_or_node_id: String,
    pub policy_id: String,
    pub policy_version: u64,
    pub primary_rule_id: String,
    pub trigger_events: Vec<TriggerEvent>,
    pub priority: u8,
    pub triggered_at_ms: i64,
    pub window_start_ms: i64,
    pub window_end_ms: i64,
    pub frames: Vec<RecorderFrame>,
}

impl ClipBundle {
    /// Compute the deterministic canonical 32-byte BLAKE3 `clip_id` for this bundle.
    pub fn compute_clip_id(&self) -> Result<[u8; 32]> {
        let canonical = serialize_canonical_clip_bundle(self)?;
        Ok(compute_canonical_clip_id(&canonical))
    }
}

fn compute_canonical_clip_id(canonical_payload: &[u8]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-tdfr-clip-id-v1\0");
    h.update(canonical_payload);
    h.finalize()
}

fn build_tdfr_aad(
    header: &[u8; TDFR_HEADER_BYTES],
    fleet_id: &str,
    vehicle_or_node_id: &str,
    clip_id: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        18 + TDFR_HEADER_BYTES + 4 + fleet_id.len() + 4 + vehicle_or_node_id.len() + 32,
    );
    aad.extend_from_slice(b"trajectdb-tdfr-v1\0");
    aad.extend_from_slice(header);
    aad.extend_from_slice(&(fleet_id.len() as u32).to_le_bytes());
    aad.extend_from_slice(fleet_id.as_bytes());
    aad.extend_from_slice(&(vehicle_or_node_id.len() as u32).to_le_bytes());
    aad.extend_from_slice(vehicle_or_node_id.as_bytes());
    aad.extend_from_slice(clip_id);
    aad
}

#[inline(never)]
fn push_u32_le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline(never)]
fn push_u64_le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline(never)]
fn push_i64_le(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline(never)]
fn write_str_u32(out: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = u32::try_from(s.len())
        .map_err(|_| crate::edge::too_large("string exceeds u32 length"))?;
    push_u32_le(out, len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

#[inline(never)]
fn write_bytes_u32(out: &mut Vec<u8>, b: &[u8]) -> Result<()> {
    let len = u32::try_from(b.len())
        .map_err(|_| crate::edge::too_large("byte payload exceeds u32 length"))?;
    push_u32_le(out, len);
    out.extend_from_slice(b);
    Ok(())
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| crate::edge::corrupt("wire reader offset overflow"))?;
        if end > self.buf.len() {
            return Err(crate::edge::corrupt("truncated TDFR payload"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_exact(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64> {
        let b = self.read_exact(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_f64(&mut self) -> Result<f64> {
        Ok(f64::from_bits(self.read_u64()?))
    }

    fn read_str(&mut self, max_len: usize) -> Result<String> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(crate::edge::corrupt("TDFR string length exceeds cap"));
        }
        let raw = self.read_exact(len)?;
        std::str::from_utf8(raw)
            .map(|s| s.to_owned())
            .map_err(|_| crate::edge::corrupt("invalid UTF-8 in TDFR bundle"))
    }

    fn read_bytes(&mut self, max_len: usize) -> Result<Vec<u8>> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(crate::edge::corrupt("TDFR byte slice length exceeds cap"));
        }
        Ok(self.read_exact(len)?.to_vec())
    }
}

struct CanonicalClipMeta<'a> {
    fleet_id: &'a str,
    vehicle_or_node_id: &'a str,
    policy_id: &'a str,
    policy_version: u64,
    primary_rule_id: &'a str,
    priority: u8,
    triggered_at_ms: i64,
    window_start_ms: i64,
    window_end_ms: i64,
    trigger_events: &'a [TriggerEvent],
    frame_count: usize,
    estimated_payload_bytes: usize,
}

#[inline(never)]
fn serialize_canonical_clip_parts(
    meta: &CanonicalClipMeta<'_>,
    frames: &mut dyn Iterator<Item = &RecorderFrame>,
) -> Result<Vec<u8>> {
    validate_ident("fleet_id", meta.fleet_id)?;
    validate_ident("vehicle_or_node_id", meta.vehicle_or_node_id)?;
    validate_ident("policy_id", meta.policy_id)?;
    validate_ident("primary_rule_id", meta.primary_rule_id)?;
    if meta.trigger_events.len() > MAX_CLIP_TRIGGERS {
        return Err(crate::edge::too_large("clip trigger count exceeds cap"));
    }
    if meta.frame_count > MAX_CLIP_FRAMES {
        return Err(crate::edge::too_large("clip frame count exceeds cap"));
    }

    let initial_cap = 256usize
        .saturating_add(meta.estimated_payload_bytes)
        .min(MAX_CLIP_BUNDLE_BYTES);
    let mut out = Vec::with_capacity(initial_cap);

    // Inner schema tag
    out.push(1u8);
    write_str_u32(&mut out, meta.fleet_id)?;
    write_str_u32(&mut out, meta.vehicle_or_node_id)?;
    write_str_u32(&mut out, meta.policy_id)?;
    push_u64_le(&mut out, meta.policy_version);
    write_str_u32(&mut out, meta.primary_rule_id)?;
    out.push(meta.priority);
    push_i64_le(&mut out, meta.triggered_at_ms);
    push_i64_le(&mut out, meta.window_start_ms);
    push_i64_le(&mut out, meta.window_end_ms);

    let trig_len = u32::try_from(meta.trigger_events.len())
        .map_err(|_| crate::edge::too_large("trigger count overflow"))?;
    push_u32_le(&mut out, trig_len);
    for ev in meta.trigger_events {
        validate_ident("rule_id", &ev.rule_id)?;
        validate_ident("policy_id", &ev.policy_id)?;
        write_str_u32(&mut out, &ev.rule_id)?;
        write_str_u32(&mut out, &ev.policy_id)?;
        push_u64_le(&mut out, ev.policy_version);
        out.push(ev.priority);
        push_i64_le(&mut out, ev.triggered_at_ms);
        push_i64_le(&mut out, ev.pre_trigger_ms);
        push_i64_le(&mut out, ev.post_trigger_ms);
        out.push(u8::from(ev.merged_into_active_clip));
    }

    let frame_len = u32::try_from(meta.frame_count)
        .map_err(|_| crate::edge::too_large("frame count overflow"))?;
    push_u32_le(&mut out, frame_len);

    let mut written_frames = 0usize;
    for f in frames {
        written_frames += 1;
        push_i64_le(&mut out, f.timestamp_ms);
        let (mtag, msub) = f.modality.wire_pair();
        out.push(mtag);
        out.push(msub);
        if f.payload.len() > MAX_CLIP_BUNDLE_BYTES {
            return Err(crate::edge::too_large("frame payload exceeds cap"));
        }
        write_bytes_u32(&mut out, &f.payload)?;
        if f.metrics.len() > MAX_FRAME_METRICS {
            return Err(crate::edge::too_large("frame metrics count exceeds cap"));
        }
        let mlen = u32::try_from(f.metrics.len())
            .map_err(|_| crate::edge::too_large("metrics count overflow"))?;
        push_u32_le(&mut out, mlen);
        for (k, &v) in &f.metrics {
            if k.len() > MAX_IDENTIFIER_BYTES {
                return Err(crate::edge::inv_arg("frame metric key exceeds maximum length"));
            }
            write_str_u32(&mut out, k)?;
            push_u64_le(&mut out, v.to_bits());
        }
        if out.len() > MAX_CLIP_BUNDLE_BYTES {
            return Err(crate::edge::too_large("serialized clip payload exceeds cap"));
        }
    }
    if written_frames != meta.frame_count {
        return Err(crate::edge::corrupt(
            "frame count mismatch during clip serialization",
        ));
    }
    Ok(out)
}

fn serialize_canonical_clip_bundle(bundle: &ClipBundle) -> Result<Vec<u8>> {
    let est_bytes: usize = bundle.frames.iter().map(|f| f.payload.len() + 32).sum();
    let meta = CanonicalClipMeta {
        fleet_id: &bundle.fleet_id,
        vehicle_or_node_id: &bundle.vehicle_or_node_id,
        policy_id: &bundle.policy_id,
        policy_version: bundle.policy_version,
        primary_rule_id: &bundle.primary_rule_id,
        priority: bundle.priority,
        triggered_at_ms: bundle.triggered_at_ms,
        window_start_ms: bundle.window_start_ms,
        window_end_ms: bundle.window_end_ms,
        trigger_events: &bundle.trigger_events,
        frame_count: bundle.frames.len(),
        estimated_payload_bytes: est_bytes,
    };
    serialize_canonical_clip_parts(&meta, &mut bundle.frames.iter())
}

fn deserialize_canonical_clip_bundle(buf: &[u8], clip_id: [u8; 32]) -> Result<ClipBundle> {
    let mut r = WireReader::new(buf);
    let schema_ver = r.read_u8()?;
    if schema_ver != 1 {
        return Err(crate::edge::corrupt("unsupported TDFR inner schema version"));
    }
    let fleet_id = r.read_str(MAX_IDENTIFIER_BYTES)?;
    let vehicle_or_node_id = r.read_str(MAX_IDENTIFIER_BYTES)?;
    let policy_id = r.read_str(MAX_IDENTIFIER_BYTES)?;
    let policy_version = r.read_u64()?;
    let primary_rule_id = r.read_str(MAX_IDENTIFIER_BYTES)?;
    let priority = r.read_u8()?;
    let triggered_at_ms = r.read_i64()?;
    let window_start_ms = r.read_i64()?;
    let window_end_ms = r.read_i64()?;

    let trig_count = r.read_u32()? as usize;
    if trig_count > MAX_CLIP_TRIGGERS {
        return Err(crate::edge::corrupt("TDFR trigger_events count exceeds cap"));
    }
    let mut trigger_events = Vec::with_capacity(trig_count.min(MAX_WIRE_PREALLOC));
    for _ in 0..trig_count {
        let rule_id = r.read_str(MAX_IDENTIFIER_BYTES)?;
        let ev_policy_id = r.read_str(MAX_IDENTIFIER_BYTES)?;
        let ev_policy_version = r.read_u64()?;
        let ev_priority = r.read_u8()?;
        let ev_triggered_at_ms = r.read_i64()?;
        let ev_pre_trigger_ms = r.read_i64()?;
        let ev_post_trigger_ms = r.read_i64()?;
        let merged_byte = r.read_u8()?;
        let merged_into_active_clip = match merged_byte {
            0 => false,
            1 => true,
            _ => return Err(crate::edge::corrupt("invalid boolean byte in TDFR TriggerEvent")),
        };
        trigger_events.push(TriggerEvent {
            rule_id,
            policy_id: ev_policy_id,
            policy_version: ev_policy_version,
            priority: ev_priority,
            triggered_at_ms: ev_triggered_at_ms,
            pre_trigger_ms: ev_pre_trigger_ms,
            post_trigger_ms: ev_post_trigger_ms,
            merged_into_active_clip,
        });
    }

    let frame_count = r.read_u32()? as usize;
    if frame_count > MAX_CLIP_FRAMES {
        return Err(crate::edge::corrupt("TDFR frame_count exceeds cap"));
    }
    // Minimum frame size on wire is 18 bytes (8 ts + 2 modality + 4 payload_len + 4 metrics_len).
    if frame_count.saturating_mul(18) > r.remaining() {
        return Err(crate::edge::corrupt(
            "TDFR declared frame_count exceeds remaining payload bytes",
        ));
    }
    let mut frames = Vec::with_capacity(frame_count.min(MAX_WIRE_PREALLOC));
    for _ in 0..frame_count {
        let timestamp_ms = r.read_i64()?;
        let mtag = r.read_u8()?;
        let msub = r.read_u8()?;
        let modality = FrameModality::from_wire_pair(mtag, msub)?;
        let payload = r.read_bytes(MAX_CLIP_BUNDLE_BYTES)?;
        let metric_count = r.read_u32()? as usize;
        if metric_count > MAX_FRAME_METRICS {
            return Err(crate::edge::corrupt("TDFR frame metric_count exceeds cap"));
        }
        let mut metrics = BTreeMap::new();
        for _ in 0..metric_count {
            let k = r.read_str(MAX_IDENTIFIER_BYTES)?;
            let v = r.read_f64()?;
            metrics.insert(k, v);
        }
        frames.push(RecorderFrame {
            timestamp_ms,
            modality,
            payload,
            metrics,
        });
    }

    if r.remaining() != 0 {
        return Err(crate::edge::corrupt("trailing unexpected bytes in TDFR canonical payload"));
    }

    Ok(ClipBundle {
        clip_id,
        fleet_id,
        vehicle_or_node_id,
        policy_id,
        policy_version,
        primary_rule_id,
        trigger_events,
        priority,
        triggered_at_ms,
        window_start_ms,
        window_end_ms,
        frames,
    })
}

struct SealHeaderMeta<'a> {
    clip_id: [u8; 32],
    fleet_id: &'a str,
    vehicle_or_node_id: &'a str,
    triggered_at_ms: i64,
    priority: u8,
}

fn seal_canonical_payload(
    mut canonical: Vec<u8>,
    meta: &SealHeaderMeta<'_>,
    key: Option<&EdgeEncryptionKey>,
    compress: bool,
) -> Result<Vec<u8>> {
    let encrypted = key.is_some();
    let mut flags = 0u16;
    if encrypted {
        flags |= TDFR_FLAG_ENCRYPTED;
    }
    if compress {
        flags |= TDFR_FLAG_LZ4;
    }

    let mut wire_plain = if compress {
        let compressed = lz4::compress(&canonical);
        if encrypted {
            xchacha20::zeroize_bytes(&mut canonical);
        }
        compressed
    } else {
        canonical
    };

    let body_len = if encrypted {
        wire_plain
            .len()
            .checked_add(xchacha20::TAG_LEN)
            .ok_or_else(|| crate::edge::too_large("encrypted clip size overflow"))?
    } else {
        wire_plain.len()
    };

    let total_len = TDFR_HEADER_BYTES
        .checked_add(body_len)
        .and_then(|n| n.checked_add(TDFR_TRAILER_BYTES))
        .ok_or_else(|| crate::edge::too_large("TDFR bundle size overflow"))?;
    if total_len > MAX_CLIP_BUNDLE_BYTES {
        if encrypted {
            xchacha20::zeroize_bytes(&mut wire_plain);
        }
        return Err(crate::edge::too_large("TDFR bundle size exceeds ceiling"));
    }

    let body_len_u32 = u32::try_from(body_len).map_err(|_| {
        if encrypted {
            xchacha20::zeroize_bytes(&mut wire_plain);
        }
        crate::edge::too_large("TDFR body_len exceeds u32")
    })?;

    let mut header = [0u8; TDFR_HEADER_BYTES];
    header[0..4].copy_from_slice(&TDFR_MAGIC);
    header[4..6].copy_from_slice(&TDFR_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&flags.to_le_bytes());
    header[8..40].copy_from_slice(&meta.clip_id);
    header[40..48].copy_from_slice(&meta.triggered_at_ms.to_le_bytes());
    header[48] = meta.priority;
    // header[49..52] = reserved zeros
    header[76..80].copy_from_slice(&body_len_u32.to_le_bytes());

    let body = if let Some(enc_key) = key {
        let mut nonce_ctx = Vec::with_capacity(
            16 + meta.fleet_id.len() + meta.vehicle_or_node_id.len() + 32,
        );
        nonce_ctx.extend_from_slice(b"tdfr-nonce-v1\0");
        nonce_ctx.extend_from_slice(&(meta.fleet_id.len() as u32).to_le_bytes());
        nonce_ctx.extend_from_slice(meta.fleet_id.as_bytes());
        nonce_ctx.extend_from_slice(&(meta.vehicle_or_node_id.len() as u32).to_le_bytes());
        nonce_ctx.extend_from_slice(meta.vehicle_or_node_id.as_bytes());
        nonce_ctx.extend_from_slice(&meta.clip_id);

        let epoch = CLIP_NONCE_EPOCH.fetch_add(1, Ordering::Relaxed);
        let nonce = match xchacha20::generate_nonce_24_with_context(
            Some(enc_key.as_bytes()),
            &nonce_ctx,
            epoch,
        ) {
            Ok(n) => n,
            Err(e) => {
                xchacha20::zeroize_bytes(&mut wire_plain);
                return Err(e);
            }
        };
        header[52..76].copy_from_slice(&nonce);

        let aad = build_tdfr_aad(&header, meta.fleet_id, meta.vehicle_or_node_id, &meta.clip_id);
        let ct_and_tag =
            xchacha20::xchacha20_poly1305_encrypt(enc_key.as_bytes(), &nonce, &aad, &wire_plain);
        xchacha20::zeroize_bytes(&mut wire_plain);
        ct_and_tag
    } else {
        wire_plain
    };

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    let checksum = crc32c(&out);
    out.extend_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

/// Encode a [`ClipBundle`] into a `TDFR` v1 binary container with hardware-accelerated CRC32C,
/// optional LZ4 compression, BLAKE3 content-addressed `clip_id`, and optional
/// `XChaCha20-Poly1305` AEAD encryption bound to `fleet_id || vehicle_or_node_id || clip_id`.
pub fn encode_clip_bundle(
    bundle: &ClipBundle,
    key: Option<&EdgeEncryptionKey>,
    compress: bool,
) -> Result<Vec<u8>> {
    let canonical = serialize_canonical_clip_bundle(bundle)?;
    let computed_id = compute_canonical_clip_id(&canonical);
    if bundle.clip_id != [0u8; 32] && !ct_eq_32(&bundle.clip_id, &computed_id) {
        return Err(crate::edge::inv_arg(
            "ClipBundle.clip_id does not match canonical BLAKE3 digest",
        ));
    }
    let meta = SealHeaderMeta {
        clip_id: computed_id,
        fleet_id: &bundle.fleet_id,
        vehicle_or_node_id: &bundle.vehicle_or_node_id,
        triggered_at_ms: bundle.triggered_at_ms,
        priority: bundle.priority,
    };
    seal_canonical_payload(canonical, &meta, key, compress)
}

/// Fail-closed decoder for `TDFR` v1 binary clip bundles.
///
/// Verifies:
/// 1. Header magic (`TDFR`), version (`1`), flags, reserved bytes, and exact length.
/// 2. Trailing CRC32C checksum BEFORE decryption or decompression.
/// 3. Encryption/downgrade discipline: encrypted bundles require `Some(key)`; unencrypted bundles
///    reject `Some(key)` to prevent plaintext-downgrade attacks.
/// 4. `XChaCha20-Poly1305` constant-time AEAD tag bound to `header || expected_fleet_id || expected_vehicle_or_node_id || clip_id`.
/// 5. Bounded LZ4 decompression (if `TDFR_FLAG_LZ4` is set).
/// 6. Recomputed canonical BLAKE3 `clip_id` and cross-checked `(fleet_id, vehicle_or_node_id, priority, triggered_at_ms)`.
pub fn decode_clip_bundle(
    bytes: &[u8],
    expected_fleet_id: &str,
    expected_vehicle_or_node_id: &str,
    key: Option<&EdgeEncryptionKey>,
) -> Result<ClipBundle> {
    let min_len = TDFR_HEADER_BYTES + TDFR_TRAILER_BYTES;
    if bytes.len() < min_len {
        return Err(crate::edge::corrupt("TDFR clip bundle too short"));
    }
    if bytes.len() > MAX_CLIP_BUNDLE_BYTES {
        return Err(crate::edge::too_large("TDFR clip bundle size exceeds ceiling"));
    }

    let mut header = [0u8; TDFR_HEADER_BYTES];
    header.copy_from_slice(&bytes[..TDFR_HEADER_BYTES]);

    if header[0..4] != TDFR_MAGIC {
        return Err(crate::edge::corrupt("invalid TDFR clip magic bytes"));
    }
    let version = u16::from_le_bytes([header[4], header[5]]);
    if version != TDFR_VERSION {
        return Err(crate::edge::corrupt("unsupported TDFR clip version"));
    }
    let flags = u16::from_le_bytes([header[6], header[7]]);
    if (flags & !TDFR_KNOWN_FLAGS) != 0 {
        return Err(crate::edge::corrupt("unknown TDFR header flags"));
    }
    if header[49..52] != [0, 0, 0] {
        return Err(crate::edge::corrupt("non-zero reserved bytes in TDFR header"));
    }

    let body_len = u32::from_le_bytes([header[76], header[77], header[78], header[79]]) as usize;
    let expected_total = TDFR_HEADER_BYTES
        .checked_add(body_len)
        .and_then(|n| n.checked_add(TDFR_TRAILER_BYTES))
        .ok_or_else(|| crate::edge::corrupt("TDFR body_len arithmetic overflow"))?;
    if bytes.len() != expected_total {
        return Err(crate::edge::corrupt("TDFR length mismatch"));
    }

    // Verify CRC32C over header + body BEFORE touching AEAD or LZ4.
    let crc_offset = bytes.len() - TDFR_TRAILER_BYTES;
    let stored_crc = u32::from_le_bytes([
        bytes[crc_offset],
        bytes[crc_offset + 1],
        bytes[crc_offset + 2],
        bytes[crc_offset + 3],
    ]);
    let actual_crc = crc32c(&bytes[..crc_offset]);
    if stored_crc != actual_crc {
        return Err(crate::edge::corrupt("TDFR CRC32C mismatch"));
    }

    let mut clip_id = [0u8; 32];
    clip_id.copy_from_slice(&header[8..40]);
    let triggered_at_ms = i64::from_le_bytes([
        header[40], header[41], header[42], header[43], header[44], header[45], header[46],
        header[47],
    ]);
    let priority = header[48];
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&header[52..76]);

    let body = &bytes[TDFR_HEADER_BYTES..crc_offset];
    let encrypted = (flags & TDFR_FLAG_ENCRYPTED) != 0;
    let compressed = (flags & TDFR_FLAG_LZ4) != 0;

    let mut wire_plain = match (encrypted, key) {
        (true, Some(enc_key)) => {
            let aad = build_tdfr_aad(&header, expected_fleet_id, expected_vehicle_or_node_id, &clip_id);
            xchacha20::xchacha20_poly1305_decrypt(enc_key.as_bytes(), &nonce, &aad, body)?
        }
        (true, None) => {
            return Err(crate::edge::perm_denied(
                "encrypted TDFR clip bundle requires EdgeEncryptionKey to decode",
            ));
        }
        (false, Some(_)) => {
            return Err(crate::edge::corrupt(
                "expected encrypted TDFR clip bundle but received unencrypted payload (downgrade rejected)",
            ));
        }
        (false, None) => {
            if nonce != [0u8; 24] {
                return Err(crate::edge::corrupt(
                    "unencrypted TDFR clip bundle has non-zero nonce field",
                ));
            }
            body.to_vec()
        }
    };

    let mut canonical = if compressed {
        let decompressed = lz4::decompress_bounded(&wire_plain, MAX_CLIP_BUNDLE_BYTES);
        if encrypted {
            xchacha20::zeroize_bytes(&mut wire_plain);
        }
        decompressed?
    } else {
        wire_plain
    };

    let actual_clip_id = compute_canonical_clip_id(&canonical);
    if !ct_eq_32(&actual_clip_id, &clip_id) {
        if encrypted {
            xchacha20::zeroize_bytes(&mut canonical);
        }
        return Err(crate::edge::corrupt("TDFR canonical BLAKE3 clip_id mismatch"));
    }

    let bundle_res = deserialize_canonical_clip_bundle(&canonical, clip_id);
    if encrypted {
        xchacha20::zeroize_bytes(&mut canonical);
    }
    let bundle = bundle_res?;

    if bundle.fleet_id != expected_fleet_id {
        return Err(crate::edge::corrupt("TDFR fleet_id mismatch"));
    }
    if bundle.vehicle_or_node_id != expected_vehicle_or_node_id {
        return Err(crate::edge::corrupt("TDFR vehicle_or_node_id mismatch"));
    }
    if bundle.priority != priority || bundle.triggered_at_ms != triggered_at_ms {
        return Err(crate::edge::corrupt(
            "TDFR header metadata does not match inner canonical clip payload",
        ));
    }

    Ok(bundle)
}

// ── Bandwidth-Aware Priority Upload Queue ────────────────────────────────────────────────────────

/// Outcome of attempting to enqueue a [`FrozenClip`] into [`UploadQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueStatus {
    /// Clip inserted into the priority upload queue; `evicted` lower-priority/older clips were evicted.
    Enqueued { evicted: usize },
    /// Clip rejected because its `clip_id` is already queued, in-flight, or acknowledged.
    Duplicate,
    /// Clip dropped because the queue is full of equal-or-higher priority clips (P0 safety protected).
    DroppedLowPriority,
    /// Clip rejected because its single-clip size exceeds `max_upload_queue_bytes`.
    TooLarge,
}

/// Runtime metrics snapshot for [`UploadQueue`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadQueueStats {
    pub queued_clips: usize,
    pub queued_bytes: usize,
    pub in_flight_clips: usize,
    pub acked_clips: u64,
    pub evicted_low_priority: u64,
    pub dropped_low_priority: u64,
    pub dropped_duplicate: u64,
    pub dropped_too_large: u64,
}

/// Ids of acknowledged clips, oldest first in `order`.
#[derive(Debug, Clone, Default)]
struct AckedClips {
    ids: Hash32Set,
    order: VecDeque<[u8; 32]>,
}

/// Bandwidth-aware priority queue holding sealed [`FrozenClip`]s awaiting cellular/Wi-Fi upload.
///
/// Ordering:
/// - **Drain priority**: `priority ASC` (`0` = P0 safety first), then `triggered_at_ms DESC`
///   (newest critical incident first), then `clip_id ASC`.
/// - **Eviction order**: `priority DESC` (`255` lowest telemetry evicted first), then
///   `triggered_at_ms ASC` (oldest first). Higher-priority clips are **never** evicted to make
///   room for lower-priority clips.
#[derive(Debug, Clone)]
pub struct UploadQueue {
    max_clips: usize,
    max_bytes: usize,
    clips: Vec<Arc<FrozenClip>>,
    queued_bytes: usize,
    pending_ids: Hash32Set,
    in_flight_ids: Hash32Set,
    in_flight_clips: Vec<Arc<FrozenClip>>,
    in_flight_clip_bytes: usize,
    /// Shared between recorder copies until one of them records another ACK. A WAL record can
    /// then refer to the list of the recorder before it instead of repeating up to 2 MiB.
    #[cfg(not(target_arch = "wasm32"))]
    acked: Arc<AckedClips>,
    // The browser build never writes such records. Copy-on-write would only make it larger.
    #[cfg(target_arch = "wasm32")]
    acked: AckedClips,
    acked_total: u64,
    evicted_low_priority: u64,
    dropped_low_priority: u64,
    dropped_duplicate: u64,
    dropped_too_large: u64,
}

impl UploadQueue {
    /// Create a bounded priority upload queue.
    pub fn new(max_clips: usize, max_bytes: usize) -> Result<Self> {
        if max_clips == 0 {
            return Err(crate::edge::inv_arg("UploadQueue max_clips must be > 0"));
        }
        if max_bytes == 0 {
            return Err(crate::edge::inv_arg("UploadQueue max_bytes must be > 0"));
        }
        Ok(Self {
            max_clips,
            max_bytes,
            clips: Vec::new(),
            queued_bytes: 0,
            pending_ids: Hash32Set::new(),
            in_flight_ids: Hash32Set::new(),
            in_flight_clips: Vec::new(),
            in_flight_clip_bytes: 0,
            acked: Default::default(),
            acked_total: 0,
            evicted_low_priority: 0,
            dropped_low_priority: 0,
            dropped_duplicate: 0,
            dropped_too_large: 0,
        })
    }

    #[inline]
    fn cmp_drain_order(a: &FrozenClip, b: &FrozenClip) -> std::cmp::Ordering {
        a.priority
            .cmp(&b.priority)
            .then_with(|| b.triggered_at_ms.cmp(&a.triggered_at_ms))
            .then_with(|| a.clip_id.cmp(&b.clip_id))
    }

    /// Returns `true` if existing `candidate` is strictly lower-value than `incoming`
    /// and therefore eligible to be evicted to make room for `incoming`.
    #[inline]
    fn is_evictable_for(candidate: &FrozenClip, incoming: &FrozenClip) -> bool {
        if candidate.priority > incoming.priority {
            true
        } else if candidate.priority == incoming.priority {
            candidate.triggered_at_ms < incoming.triggered_at_ms
        } else {
            false
        }
    }

    /// Enqueue a frozen clip while strictly enforcing duplicate suppression, `max_clips`,
    /// `max_bytes`, and low-priority-first eviction.
    pub fn enqueue(&mut self, clip: FrozenClip) -> EnqueueStatus {
        self.enqueue_shared(Arc::new(clip))
    }

    fn enqueue_shared(&mut self, clip: Arc<FrozenClip>) -> EnqueueStatus {
        if self.pending_ids.contains(&clip.clip_id)
            || self.in_flight_ids.contains(&clip.clip_id)
            || self.acked.ids.contains(&clip.clip_id)
        {
            self.dropped_duplicate += 1;
            return EnqueueStatus::Duplicate;
        }

        let clip_bytes = clip.sealed_bytes.len();
        if clip_bytes > self.max_bytes {
            self.dropped_too_large += 1;
            return EnqueueStatus::TooLarge;
        }

        // Count cached uploads against both recovery limits. A higher-priority
        // incident may preempt telemetry, including a copy already being uploaded.
        let count = self.clips.len() + self.in_flight_clips.len();
        let bytes = self.queued_bytes.saturating_add(self.in_flight_clip_bytes);
        if count < self.max_clips
            && bytes.saturating_add(clip_bytes) <= self.max_bytes
        {
            self.pending_ids.insert(clip.clip_id);
            self.queued_bytes = self.queued_bytes.saturating_add(clip_bytes);
            self.clips.push(clip);
            return EnqueueStatus::Enqueued { evicted: 0 };
        }

        // Dry-run eviction selection (worst priority first, oldest first) BEFORE mutating the queue,
        // so we never evict anything if the incoming clip still wouldn't fit.
        let queued = self.clips.len();
        let mut evict_indices: Vec<_> = self
            .clips
            .iter()
            .chain(&self.in_flight_clips)
            .enumerate()
            .filter(|(idx, c)| {
                if *idx < queued {
                    Self::is_evictable_for(c, &clip)
                } else {
                    // Never preempt an unacknowledged P0 or another equal-priority upload.
                    c.priority > clip.priority
                }
            })
            .collect();

        crate::edge::heapsort_by(&mut evict_indices, |(_, a), (_, b)| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.triggered_at_ms.cmp(&b.triggered_at_ms))
                .then_with(|| a.clip_id.cmp(&b.clip_id))
        });

        let mut simulated_count = count;
        let mut simulated_bytes = bytes;
        let mut chosen = Vec::new();
        for (idx, candidate) in evict_indices {
            if simulated_count < self.max_clips
                && simulated_bytes.saturating_add(clip_bytes) <= self.max_bytes
            {
                break;
            }
            simulated_count -= 1;
            simulated_bytes = simulated_bytes.saturating_sub(candidate.sealed_len());
            chosen.push(idx);
        }

        if simulated_count >= self.max_clips
            || simulated_bytes.saturating_add(clip_bytes) > self.max_bytes
        {
            self.dropped_low_priority += 1;
            return EnqueueStatus::DroppedLowPriority;
        }

        // Apply selected evictions (remove highest indices first to preserve index validity).
        crate::edge::heapsort_by(&mut chosen, |a, b| b.cmp(a));
        let evicted = chosen.len();
        for idx in chosen {
            if idx < queued {
                let removed = self.clips.swap_remove(idx);
                self.pending_ids.remove(&removed.clip_id);
                self.queued_bytes -= removed.sealed_len();
            } else {
                let removed = self.in_flight_clips.swap_remove(idx - queued);
                self.in_flight_clip_bytes -= removed.sealed_len();
                // The uploader may still ACK, or NACK with the complete clip.
                // Keep its ID for those calls, without persisting an absent payload.
            }
        }
        self.evicted_low_priority += evicted as u64;

        self.pending_ids.insert(clip.clip_id);
        self.queued_bytes = self.queued_bytes.saturating_add(clip_bytes);
        self.clips.push(clip);
        EnqueueStatus::Enqueued { evicted }
    }

    /// Drain a byte-budgeted upload batch in strict priority order (`priority ASC`,
    /// `triggered_at_ms DESC`).
    ///
    /// A lower-priority clip will never jump ahead of a higher-priority clip that did not fit
    /// into `max_bytes` (preventing noisy P3 telemetry from consuming cellular quota while P0
    /// safety footage waits for bandwidth).
    pub fn drain_upload_batch(&mut self, max_bytes: usize) -> Vec<FrozenClip> {
        self.drain_upload_batch_with_max_priority(max_bytes, u8::MAX)
    }

    /// Drain a byte-budgeted upload batch restricted to `clip.priority <= max_priority`
    /// (e.g., `max_priority = 1` on metered LTE cellular, `u8::MAX` on Wi-Fi).
    #[inline(never)]
    pub fn drain_upload_batch_with_max_priority(
        &mut self,
        max_bytes: usize,
        max_priority: u8,
    ) -> Vec<FrozenClip> {
        if max_bytes == 0 || self.clips.is_empty() {
            return Vec::new();
        }
        // Retired leases must not stall uploads if the sender never replies.
        if self.in_flight_ids.len() == MAX_IN_FLIGHT_CLIP_IDS
            && self.in_flight_clips.len() < MAX_IN_FLIGHT_CLIP_IDS
        {
            self.in_flight_ids.clear();
            for c in &self.in_flight_clips {
                self.in_flight_ids.insert(c.clip_id);
            }
        }
        crate::edge::heapsort_by(&mut self.clips, |a, b| Self::cmp_drain_order(a, b));

        let mut remaining_budget = max_bytes;
        let mut blocked_priority: Option<u8> = None;
        let mut drained = Vec::new();
        let all_clips = std::mem::take(&mut self.clips);
        let mut kept = Vec::with_capacity(all_clips.len());

        for clip in all_clips {
            let sz = clip.sealed_bytes.len();
            let eligible_tier = clip.priority <= max_priority
                && blocked_priority.is_none_or(|bp| clip.priority <= bp);

            if eligible_tier && sz <= remaining_budget && self.in_flight_ids.len() < MAX_IN_FLIGHT_CLIP_IDS {
                remaining_budget -= sz;
                self.pending_ids.remove(&clip.clip_id);
                self.queued_bytes = self.queued_bytes.saturating_sub(sz);
                self.record_in_flight(&clip);
                drained.push((*clip).clone());
            } else {
                // Preserve priority blocking ONLY when this clip fits in a full `max_bytes`
                // tick budget (it merely exceeded `remaining_budget` after prior clips drained).
                // If a single clip exceeds the ENTIRE `max_bytes` link tick budget (`sz > max_bytes`),
                // skip it for this tick so it cannot permanently starve smaller P1..P255 clips!
                if eligible_tier
                    && sz > remaining_budget
                    && sz <= max_bytes
                    && blocked_priority.is_none()
                {
                    blocked_priority = Some(clip.priority);
                }
                kept.push(clip);
            }
        }
        self.clips = kept;
        drained
    }

    fn take_in_flight_clip(&mut self, clip_id: &[u8; 32]) -> Option<FrozenClip> {
        let pos = self.in_flight_clips.iter().position(|c| &c.clip_id == clip_id)?;
        let removed = self.in_flight_clips.remove(pos);
        self.in_flight_clip_bytes = self
            .in_flight_clip_bytes
            .saturating_sub(removed.sealed_bytes.len());
        Some(Arc::unwrap_or_clone(removed))
    }

    #[inline(never)]
    fn record_in_flight(&mut self, clip: &Arc<FrozenClip>) {
        self.in_flight_ids.insert(clip.clip_id);
        self.in_flight_clip_bytes += clip.sealed_len();
        self.in_flight_clips.push(clip.clone());
    }

    /// IDs the uploader can explicitly NACK when recovering in-process.
    pub fn in_flight_clip_ids(&self) -> Vec<String> {
        self.in_flight_clips.iter().map(|c| c.clip_id_hex()).collect()
    }

    /// Update queue clip and byte limits in-place, evicting lowest-priority / oldest queued clips
    /// first while preserving higher-priority safety clips, `in_flight_ids`, and the ACK history.
    #[inline(never)]
    pub(crate) fn update_limits(&mut self, max_clips: usize, max_bytes: usize) {
        self.max_clips = max_clips;
        self.max_bytes = max_bytes;
        while self.clips.len() + self.in_flight_clips.len() > self.max_clips
            || self.queued_bytes + self.in_flight_clip_bytes > self.max_bytes {
            let mut worst_idx: Option<usize> = None;
            for (idx, c) in self.clips.iter().enumerate() {
                let replace = match worst_idx {
                    None => true,
                    Some(wi) => {
                        let w = &self.clips[wi];
                        c.priority > w.priority
                            || (c.priority == w.priority && c.triggered_at_ms < w.triggered_at_ms)
                            || (c.priority == w.priority
                                && c.triggered_at_ms == w.triggered_at_ms
                                && c.clip_id < w.clip_id)
                    }
                };
                if replace {
                    worst_idx = Some(idx);
                }
            }
            let Some(idx) = worst_idx else {
                break;
            };
            let removed = self.clips.swap_remove(idx);
            self.pending_ids.remove(&removed.clip_id);
            self.queued_bytes = self.queued_bytes.saturating_sub(removed.sealed_bytes.len());
            self.evicted_low_priority = self.evicted_low_priority.saturating_add(1);
        }
    }

    /// Return a non-destructive priority-ordered view of pending clips.
    pub fn peek_priority_order(&self) -> Vec<&FrozenClip> {
        let mut refs: Vec<&FrozenClip> = self.clips.iter().map(Arc::as_ref).collect();
        crate::edge::heapsort_by(&mut refs, |a, b| Self::cmp_drain_order(a, b));
        refs
    }

    /// Idempotently acknowledge that `clip_id` has been durably uploaded to TrajectDB Cloud.
    ///
    /// Returns `true` if this call newly transitioned `clip_id` to acknowledged, or `false` if it
    /// was already acknowledged (or unknown and newly recorded for duplicate suppression).
    pub fn ack_uploaded(&mut self, clip_id: [u8; 32]) -> bool {
        if self.acked.ids.contains(&clip_id) {
            return false;
        }
        let mut transitioned = self.in_flight_ids.remove(&clip_id);
        let _ = self.take_in_flight_clip(&clip_id);
        if self.pending_ids.remove(&clip_id) {
            if let Some(pos) = self.clips.iter().position(|c| c.clip_id == clip_id) {
                let removed = self.clips.swap_remove(pos);
                self.queued_bytes = self.queued_bytes.saturating_sub(removed.sealed_bytes.len());
            }
            transitioned = true;
        }
        self.record_acked(clip_id);
        if transitioned {
            self.acked_total += 1;
        }
        transitioned
    }

    /// Return a previously drained in-flight clip back into the pending queue after a transient
    /// network failure (e.g., LTE dropout).
    pub fn nack_upload(&mut self, clip: FrozenClip) -> EnqueueStatus {
        self.in_flight_ids.remove(&clip.clip_id);
        let _ = self.take_in_flight_clip(&clip.clip_id);
        self.enqueue(clip)
    }

    /// Reclaim a previously drained in-flight clip by `clip_id` alone (e.g., on LTE retry across
    /// C-ABI/WASM boundaries), removing it from in-flight tracking and re-enqueuing its cached
    /// [`FrozenClip`] if still retained.
    pub fn reclaim_in_flight(&mut self, clip_id: [u8; 32]) -> Option<EnqueueStatus> {
        self.in_flight_ids.remove(&clip_id);
        let clip = self.take_in_flight_clip(&clip_id)?;
        Some(self.enqueue(clip))
    }

    fn record_acked(&mut self, clip_id: [u8; 32]) {
        #[cfg(not(target_arch = "wasm32"))]
        let acked = Arc::make_mut(&mut self.acked);
        #[cfg(target_arch = "wasm32")]
        let acked = &mut self.acked;
        if acked.ids.insert(clip_id) {
            acked.order.push_back(clip_id);
            while acked.order.len() > MAX_ACKED_CLIP_IDS {
                if let Some(old) = acked.order.pop_front() {
                    acked.ids.remove(&old);
                }
            }
        }
    }

    /// Number of clips currently queued (not yet drained).
    #[inline]
    pub fn len(&self) -> usize {
        self.clips.len()
    }

    /// Returns `true` when no clips are pending upload.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.clips.is_empty()
    }

    /// Total sealed wire bytes currently queued.
    #[inline]
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// Number of drained clips awaiting [`UploadQueue::ack_uploaded`].
    #[inline]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight_ids.len()
    }

    /// Total clips acknowledged via [`UploadQueue::ack_uploaded`].
    #[inline]
    pub fn acked_count(&self) -> u64 {
        self.acked_total
    }

    /// Returns `true` if `clip_id` has been acknowledged.
    #[inline]
    pub fn is_acked(&self, clip_id: &[u8; 32]) -> bool {
        self.acked.ids.contains(clip_id)
    }

    /// Returns `true` if `clip_id` is currently drained and awaiting acknowledgement.
    #[inline]
    pub fn is_in_flight(&self, clip_id: &[u8; 32]) -> bool {
        self.in_flight_ids.contains(clip_id)
    }

    /// Returns `true` if `clip_id` is currently pending in the upload queue.
    #[inline]
    pub fn contains_pending(&self, clip_id: &[u8; 32]) -> bool {
        self.pending_ids.contains(clip_id)
    }

    /// Snapshot current upload queue telemetry.
    pub fn stats(&self) -> UploadQueueStats {
        UploadQueueStats {
            queued_clips: self.clips.len(),
            queued_bytes: self.queued_bytes,
            in_flight_clips: self.in_flight_ids.len(),
            acked_clips: self.acked_total,
            evicted_low_priority: self.evicted_low_priority,
            dropped_low_priority: self.dropped_low_priority,
            dropped_duplicate: self.dropped_duplicate,
            dropped_too_large: self.dropped_too_large,
        }
    }
}

// ── Flight Recorder Engine & State Machine ───────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct RingEntry {
    seq: u64,
    byte_size: usize,
    frame: Arc<RecorderFrame>,
}

#[derive(Debug, Default, Clone)]
struct RuleEvalState {
    /// Stateful consecutive divergence streaks indexed by condition AST preorder node ID.
    shadow_streaks: Vec<(usize, u32)>,
    /// Sliding barge-in timestamp lists indexed by condition AST preorder node ID.
    barge_in_windows: Vec<(usize, Vec<i64>)>,
    /// Timestamp of most recent trigger firing for cooldown enforcement.
    last_fired_ms: Option<i64>,
    /// Sliding 1-hour history of trigger timestamps for `max_clips_per_hour` rate limiting.
    hourly_fires: Vec<i64>,
}

impl RuleEvalState {
    fn streak_mut(&mut self, node: usize) -> &mut u32 {
        if let Some(pos) = self.shadow_streaks.iter().position(|(n, _)| *n == node) {
            return &mut self.shadow_streaks[pos].1;
        }
        self.shadow_streaks.push((node, 0));
        &mut self.shadow_streaks.last_mut().unwrap().1
    }

    fn barge_in_mut(&mut self, node: usize) -> &mut Vec<i64> {
        if let Some(pos) = self.barge_in_windows.iter().position(|(n, _)| *n == node) {
            return &mut self.barge_in_windows[pos].1;
        }
        self.barge_in_windows.push((node, Vec::new()));
        &mut self.barge_in_windows.last_mut().unwrap().1
    }
}

#[derive(Debug, Clone)]
struct PendingClip {
    policy_id: String,
    policy_version: u64,
    primary_rule_id: String,
    priority: u8,
    triggered_at_ms: i64,
    window_start_ms: i64,
    post_end_ms: i64,
    trigger_events: Vec<TriggerEvent>,
    frames: Vec<(u64, Arc<RecorderFrame>)>,
    seen_seqs: Vec<u64>,
    estimated_bytes: usize,
}

#[inline(never)]
fn backfill_ring_into_pending(
    ring: &VecDeque<RingEntry>,
    pending: &mut PendingClip,
    pre_start_ms: i64,
    ts: i64,
    max_pending_bytes: usize,
) {
    // The ring is ordered by sequence number. Walk it and the known numbers from newest to oldest
    // and merge them once, instead of inserting each older number at the front of a sorted list.
    let mut known = std::mem::take(&mut pending.seen_seqs);
    let mut merged = Vec::new();
    for entry in ring.iter().rev() {
        let ets = entry.frame.timestamp_ms;
        if ets >= pre_start_ms && ets <= ts {
            if pending.frames.len() >= MAX_CLIP_FRAMES
                || pending.estimated_bytes.saturating_add(entry.byte_size) > max_pending_bytes
            {
                break;
            }
            while known.last().is_some_and(|&seq| seq > entry.seq) {
                merged.extend(known.pop());
            }
            if known.last() != Some(&entry.seq) {
                merged.push(entry.seq);
                pending.frames.push((entry.seq, Arc::clone(&entry.frame)));
                pending.estimated_bytes = pending.estimated_bytes.saturating_add(entry.byte_size);
            }
        }
    }
    merged.extend(known.into_iter().rev());
    merged.reverse();
    pending.seen_seqs = merged;
}

#[inline]
fn insert_unique_u64(v: &mut Vec<u64>, seq: u64) -> bool {
    if v.last().is_none_or(|&last| seq > last) {
        v.push(seq);
        return true;
    }
    match v.binary_search(&seq) {
        Ok(_) => false,
        Err(pos) => {
            v.insert(pos, seq);
            true
        }
    }
}

/// Comprehensive telemetry snapshot for [`EdgeFlightRecorder`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlightRecorderStats {
    pub frames_ingested: u64,
    pub bytes_ingested: u64,
    pub frames_evicted_bytes: u64,
    pub frames_evicted_duration: u64,
    pub frames_dropped_oversized: u64,
    pub ring_frames_current: usize,
    pub ring_bytes_current: usize,
    pub ring_peak_bytes: usize,
    pub triggers_fired: u64,
    pub triggers_merged: u64,
    pub triggers_suppressed_cooldown: u64,
    pub triggers_suppressed_rate_limit: u64,
    pub clips_frozen: u64,
    pub clips_encrypted: u64,
    pub seal_errors: u64,
    pub frozen_raw_bytes_total: u64,
    pub frozen_sealed_bytes_total: u64,
    pub pending_clips_current: usize,
    pub upload_queue_clips: usize,
    pub upload_queue_bytes: usize,
    pub clips_evicted_low_priority: u64,
    pub clips_dropped_low_priority: u64,
    pub clips_dropped_duplicate: u64,
    pub clips_acked: u64,
}

/// Continuous encrypted edge flight-data-recorder & fleet shadow-mode trigger engine.
#[derive(Clone)]
pub struct EdgeFlightRecorder {
    config: FlightRecorderConfig,
    ring: VecDeque<RingEntry>,
    ring_bytes: usize,
    ring_peak_bytes: usize,
    ring_has_ooo: bool,
    next_seq: u64,
    max_seen_ts_ms: Option<i64>,
    last_can_ego_speed: Option<(i64, f64)>,
    active_policy: Option<TriggerPolicy>,
    /// Optional pinned OTA policy authentication mode (anti-downgrade trust anchor).
    /// Once pinned to `HybridPqPublicKey`, downgrading to HMAC/unsigned or substituting a
    /// different verifying key is strictly refused fail-closed!
    pinned_policy_auth: Option<PolicyAuthMode>,
    /// Persistent per-`policy_id` anti-rollback high-water marks (never cleared on policy switch).
    policy_high_water: Vec<(String, u64)>,
    rule_states: Vec<RuleEvalState>,
    pending_clips: Vec<PendingClip>,
    upload_queue: UploadQueue,
    // Counters
    frames_ingested: u64,
    bytes_ingested: u64,
    frames_evicted_bytes: u64,
    frames_evicted_duration: u64,
    frames_dropped_oversized: u64,
    triggers_fired: u64,
    triggers_merged: u64,
    triggers_suppressed_cooldown: u64,
    triggers_suppressed_rate_limit: u64,
    clips_frozen: u64,
    clips_encrypted: u64,
    seal_errors: u64,
    frozen_raw_bytes_total: u64,
    frozen_sealed_bytes_total: u64,
}

impl EdgeFlightRecorder {
    /// Construct a new bounded edge flight-data-recorder after validating `config`.
    pub fn new(config: FlightRecorderConfig) -> Result<Self> {
        config.validate()?;
        let upload_queue =
            UploadQueue::new(config.max_frozen_clips, config.max_upload_queue_bytes)?;
        Ok(Self {
            config,
            ring: VecDeque::new(),
            ring_bytes: 0,
            ring_peak_bytes: 0,
            ring_has_ooo: false,
            next_seq: 1,
            max_seen_ts_ms: None,
            last_can_ego_speed: None,
            active_policy: None,
            pinned_policy_auth: None,
            policy_high_water: Vec::new(),
            rule_states: Vec::new(),
            pending_clips: Vec::new(),
            upload_queue,
            frames_ingested: 0,
            bytes_ingested: 0,
            frames_evicted_bytes: 0,
            frames_evicted_duration: 0,
            frames_dropped_oversized: 0,
            triggers_fired: 0,
            triggers_merged: 0,
            triggers_suppressed_cooldown: 0,
            triggers_suppressed_rate_limit: 0,
            clips_frozen: 0,
            clips_encrypted: 0,
            seal_errors: 0,
            frozen_raw_bytes_total: 0,
            frozen_sealed_bytes_total: 0,
        })
    }

    /// Borrow the active configuration.
    #[inline]
    pub fn config(&self) -> &FlightRecorderConfig {
        &self.config
    }

    /// Borrow the currently deployed fleet [`TriggerPolicy`], if any.
    #[inline]
    pub fn active_policy(&self) -> Option<&TriggerPolicy> {
        self.active_policy.as_ref()
    }

    /// Borrow the pinned OTA [`PolicyAuthMode`], if any.
    #[inline]
    pub fn pinned_policy_auth(&self) -> Option<&PolicyAuthMode> {
        self.pinned_policy_auth.as_ref()
    }

    /// Pin an OTA [`PolicyAuthMode`] trust anchor on this recorder (strict anti-downgrade).
    ///
    /// - Once pinned to [`PolicyAuthMode::HybridPqPublicKey`], downgrading to
    ///   [`PolicyAuthMode::HmacSharedSecret`] or replacing the pinned public key is refused fail-closed.
    /// - Upgrading from [`PolicyAuthMode::HmacSharedSecret`] to [`PolicyAuthMode::HybridPqPublicKey`]
    ///   is permitted; replacing a pinned HMAC secret with a different HMAC secret is refused.
    pub fn pin_policy_auth(&mut self, auth: PolicyAuthMode) -> Result<()> {
        if let PolicyAuthMode::HmacSharedSecret(ref secret) = auth
            && secret.len() < MIN_FLEET_SIGNING_KEY_BYTES
        {
            return Err(crate::edge::inv_arg(
                "fleet_signing_key must be at least 16 bytes",
            ));
        }
        match (&self.pinned_policy_auth, &auth) {
            (
                Some(PolicyAuthMode::HybridPqPublicKey(pinned_vk)),
                PolicyAuthMode::HybridPqPublicKey(new_vk),
            ) => {
                if pinned_vk == new_vk {
                    Ok(())
                } else {
                    Err(crate::edge::perm_denied(
                        "refusing to replace already-pinned HybridPqPublicKey policy auth anchor",
                    ))
                }
            }
            (Some(PolicyAuthMode::HybridPqPublicKey(_)), PolicyAuthMode::HmacSharedSecret(_)) => {
                Err(crate::edge::perm_denied(
                    "refusing to downgrade pinned HybridPqPublicKey policy auth to HmacSharedSecret",
                ))
            }
            (
                Some(PolicyAuthMode::HmacSharedSecret(pinned_sec)),
                PolicyAuthMode::HmacSharedSecret(new_sec),
            ) => {
                if ct_eq_slice(pinned_sec, new_sec) {
                    Ok(())
                } else {
                    Err(crate::edge::perm_denied(
                        "refusing to replace already-pinned HmacSharedSecret policy auth anchor",
                    ))
                }
            }
            (Some(PolicyAuthMode::HmacSharedSecret(_)), PolicyAuthMode::HybridPqPublicKey(_))
            | (None, _) => {
                self.pinned_policy_auth = Some(auth);
                Ok(())
            }
        }
    }

    /// Builder helper to pin an OTA [`PolicyAuthMode`] trust anchor at construction time.
    pub fn with_pinned_policy_auth(mut self, auth: PolicyAuthMode) -> Result<Self> {
        self.pin_policy_auth(auth)?;
        Ok(self)
    }

    /// Rotate or clear the on-vehicle clip encryption key for all subsequently frozen clips.
    pub fn rotate_encryption_key(&mut self, new_key: Option<EdgeEncryptionKey>) {
        self.config.encryption_key = new_key;
    }

    /// Update recorder configuration in-place, validating `cfg` and trimming excess ring,
    /// pending clip, and upload queue entries WITHOUT discarding surviving ring frames,
    /// armed pending clips, queued/in-flight/acked clips, policy high-water marks, or rule state.
    #[inline(never)]
    pub fn update_config(&mut self, cfg: FlightRecorderConfig) -> Result<()> {
        cfg.validate()?;
        if cfg.max_frozen_clips < self.upload_queue.in_flight_clips.len()
            || cfg.max_upload_queue_bytes < self.upload_queue.in_flight_clip_bytes
        {
            return Err(crate::edge::inv_arg("recorder limits would discard in-flight clips"));
        }
        self.config = cfg;

        // Trim ring to satisfy updated duration and byte caps.
        if let Some(newest_ts) = self.max_seen_ts_ms {
            let duration_cutoff = newest_ts.saturating_sub(self.config.max_ring_duration_ms);
            self.evict_expired_ring_frames(duration_cutoff);
        }
        while self.ring_bytes > self.config.max_ring_bytes {
            let Some(evicted) = self.ring.pop_front() else {
                break;
            };
            self.ring_bytes = self.ring_bytes.saturating_sub(evicted.byte_size);
            self.frames_evicted_bytes = self.frames_evicted_bytes.saturating_add(1);
        }

        // Trim upload queue in-place (preserving P0 safety clips over lower priorities).
        self.upload_queue.update_limits(
            self.config.max_frozen_clips,
            self.config.max_upload_queue_bytes,
        );

        // Enforce updated pending clip count cap by finalizing earliest-ending clips into queue.
        let max_pending = self.max_pending_clips();
        while self.pending_clips.len() > max_pending {
            self.finalize_earliest_pending_clip();
        }
        Ok(())
    }

    #[inline]
    fn max_pending_bytes(&self) -> usize {
        self.config
            .max_upload_queue_bytes
            .min(MAX_CLIP_BUNDLE_BYTES)
    }

    #[inline]
    fn max_pending_clips(&self) -> usize {
        self.config.max_frozen_clips.max(MIN_MAX_PENDING_CLIPS)
    }

    fn policy_high_water_get(&self, policy_id: &str) -> Option<u64> {
        self.policy_high_water
            .iter()
            .find(|(id, _)| id == policy_id)
            .map(|(_, v)| *v)
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) fn policy_high_water_set(&mut self, policy_id: String, version: u64) -> Option<u64> {
        if let Some((_, v)) = self
            .policy_high_water
            .iter_mut()
            .find(|(id, _)| id == &policy_id)
        {
            let prev = *v;
            *v = version;
            return Some(prev);
        }
        self.policy_high_water.push((policy_id, version));
        None
    }

    /// Check anti-rollback high-water guard for `policy` without mutating recorder state.
    pub fn check_policy_anti_rollback(&self, policy: &TriggerPolicy) -> Result<()> {
        if let Some(hw) = self.policy_high_water_get(&policy.policy_id)
            && policy.version <= hw
        {
            return Err(crate::edge::inv_arg(
                "TriggerPolicy version rejected (anti-rollback)",
            ));
        }
        Ok(())
    }

    /// Hot-deploy a versioned, BLAKE3-verified fleet [`TriggerPolicy`].
    ///
    /// Enforces persistent per-`policy_id` anti-rollback monotonicity (`new.version > high_water`)
    /// and optional `fleet_id` binding. Already-armed pending safety clips continue capturing
    /// uninterrupted across policy upgrades.
    pub fn deploy_trigger_policy(
        &mut self,
        policy: TriggerPolicy,
    ) -> Result<PolicyDeploymentSummary> {
        if self.pinned_policy_auth.is_some() {
            return Err(crate::edge::perm_denied(
                "unsigned TriggerPolicy rejected: PolicyAuthMode is pinned on EdgeFlightRecorder",
            ));
        }
        policy.verify_integrity()?;
        self.install_verified_policy(policy)
    }

    /// Hot-deploy a fleet [`TriggerPolicy`] after verifying both its BLAKE3 integrity hash AND its
    /// HMAC-SHA256 `fleet_signature`.
    pub fn deploy_signed_trigger_policy(
        &mut self,
        policy: TriggerPolicy,
        fleet_signing_key: &[u8],
    ) -> Result<PolicyDeploymentSummary> {
        match &self.pinned_policy_auth {
            Some(PolicyAuthMode::HybridPqPublicKey(_)) => {
                return Err(crate::edge::perm_denied(
                    "HMAC-signed TriggerPolicy rejected: HybridPqPublicKey policy auth is pinned (anti-downgrade)",
                ));
            }
            Some(PolicyAuthMode::HmacSharedSecret(pinned_secret))
                if !ct_eq_slice(fleet_signing_key, pinned_secret) =>
            {
                return Err(crate::edge::perm_denied(
                    "HMAC fleet_signing_key does not match pinned HmacSharedSecret",
                ));
            }
            _ => {}
        }
        policy.verify_signature(fleet_signing_key)?;
        self.install_verified_policy(policy)
    }

    /// Hot-deploy a fleet [`TriggerPolicy`] after verifying its BLAKE3 integrity hash AND its
    /// asymmetric Hybrid Post-Quantum (`ML-DSA-65 + Ed25519`) signature against a baked-in public
    /// [`HybridPqVerifyingKey`] (zero shared secrets on the edge device!).
    pub fn deploy_hybrid_signed_trigger_policy(
        &mut self,
        policy: TriggerPolicy,
        verifying_key: &HybridPqVerifyingKey,
    ) -> Result<PolicyDeploymentSummary> {
        match &self.pinned_policy_auth {
            Some(PolicyAuthMode::HybridPqPublicKey(pinned_vk)) => {
                if verifying_key != pinned_vk {
                    return Err(crate::edge::perm_denied(
                        "HybridPqVerifyingKey does not match pinned HybridPqPublicKey on EdgeFlightRecorder",
                    ));
                }
            }
            Some(PolicyAuthMode::HmacSharedSecret(_)) => {
                return Err(crate::edge::perm_denied(
                    "unpinned HybridPqVerifyingKey rejected while HmacSharedSecret is pinned; upgrade via pin_policy_auth first",
                ));
            }
            None => {}
        }
        policy.verify_hybrid_pq_signature(verifying_key)?;
        self.install_verified_policy(policy)
    }

    /// Hot-deploy a fleet [`TriggerPolicy`] authenticating it with `auth` ([`PolicyAuthMode`]:
    /// either asymmetric `HybridPqPublicKey` or legacy `HmacSharedSecret`).
    pub fn deploy_authenticated_trigger_policy(
        &mut self,
        policy: TriggerPolicy,
        auth: &PolicyAuthMode,
    ) -> Result<PolicyDeploymentSummary> {
        match (&self.pinned_policy_auth, auth) {
            (
                Some(PolicyAuthMode::HybridPqPublicKey(pinned_vk)),
                PolicyAuthMode::HybridPqPublicKey(vk),
            ) => {
                if vk != pinned_vk {
                    return Err(crate::edge::perm_denied(
                        "HybridPqVerifyingKey does not match pinned HybridPqPublicKey on EdgeFlightRecorder",
                    ));
                }
            }
            (Some(PolicyAuthMode::HybridPqPublicKey(_)), PolicyAuthMode::HmacSharedSecret(_)) => {
                return Err(crate::edge::perm_denied(
                    "HMAC policy auth downgrade rejected: HybridPqPublicKey is pinned on EdgeFlightRecorder",
                ));
            }
            (
                Some(PolicyAuthMode::HmacSharedSecret(pinned_secret)),
                PolicyAuthMode::HmacSharedSecret(secret),
            ) => {
                if !ct_eq_slice(secret, pinned_secret) {
                    return Err(crate::edge::perm_denied(
                        "HMAC fleet_signing_key does not match pinned HmacSharedSecret",
                    ));
                }
            }
            (Some(PolicyAuthMode::HmacSharedSecret(_)), PolicyAuthMode::HybridPqPublicKey(_)) => {
                return Err(crate::edge::perm_denied(
                    "unpinned HybridPqPublicKey rejected while HmacSharedSecret is pinned; upgrade via pin_policy_auth first",
                ));
            }
            (None, _) => {}
        }
        policy.verify_auth(auth)?;
        self.install_verified_policy(policy)
    }

    #[inline(never)]
    fn install_verified_policy(
        &mut self,
        policy: TriggerPolicy,
    ) -> Result<PolicyDeploymentSummary> {
        if !policy.fleet_id.is_empty() && policy.fleet_id != self.config.fleet_id {
            return Err(crate::edge::perm_denied(
                "TriggerPolicy fleet_id does not match recorder fleet_id",
            ));
        }
        self.check_policy_anti_rollback(&policy)?;

        let prev_hw = self.policy_high_water_get(&policy.policy_id);
        let previous_version = prev_hw.or_else(|| self.active_policy.as_ref().map(|p| p.version));

        let summary = PolicyDeploymentSummary {
            policy_id: policy.policy_id.clone(),
            previous_version,
            new_version: policy.version,
            policy_hash: policy.policy_hash,
            rule_count: policy.rules.len(),
        };

        let rule_count = policy.rules.len();
        self.policy_high_water_set(policy.policy_id.clone(), policy.version);
        self.active_policy = Some(policy);
        self.rule_states = (0..rule_count).map(|_| RuleEvalState::default()).collect();
        Ok(summary)
    }

    #[inline(never)]
    fn evict_expired_ring_frames(&mut self, duration_cutoff: i64) {
        if self.ring_has_ooo {
            let n = self.ring.len();
            let mut evicted_bytes = 0usize;
            let mut evicted_count = 0u64;
            let mut still_ooo = false;
            let mut prev_ts: Option<i64> = None;
            for _ in 0..n {
                let Some(entry) = self.ring.pop_front() else {
                    break;
                };
                if entry.frame.timestamp_ms < duration_cutoff {
                    evicted_bytes = evicted_bytes.saturating_add(entry.byte_size);
                    evicted_count = evicted_count.saturating_add(1);
                } else {
                    if let Some(p) = prev_ts
                        && entry.frame.timestamp_ms < p
                    {
                        still_ooo = true;
                    }
                    prev_ts = Some(entry.frame.timestamp_ms);
                    self.ring.push_back(entry);
                }
            }
            self.ring_bytes = self.ring_bytes.saturating_sub(evicted_bytes);
            self.frames_evicted_duration =
                self.frames_evicted_duration.saturating_add(evicted_count);
            self.ring_has_ooo = still_ooo;
        } else {
            while let Some(front) = self.ring.front() {
                if front.frame.timestamp_ms < duration_cutoff {
                    if let Some(evicted) = self.ring.pop_front() {
                        self.ring_bytes = self.ring_bytes.saturating_sub(evicted.byte_size);
                        self.frames_evicted_duration =
                            self.frames_evicted_duration.saturating_add(1);
                    }
                } else {
                    break;
                }
            }
        }
    }

    /// Ingest one multimodal [`RecorderFrame`] into the bounded ring buffer and evaluate all
    /// active fleet trigger rules inline.
    ///
    /// Guarantees:
    /// - `ring_bytes() <= config.max_ring_bytes` at all times (even transiently).
    /// - `ring_duration_ms() <= config.max_ring_duration_ms` at all times.
    /// - Amortized `O(1)` in-order ring insertion and eviction, with `.retain` out-of-order safety.
    pub fn ingest_frame(&mut self, frame: RecorderFrame) -> Result<Vec<TriggerEvent>> {
        // Validate frame metric count & key lengths upfront so every sealed clip is always decodable.
        if frame.metrics.len() > MAX_FRAME_METRICS {
            return Err(crate::edge::too_large("frame metrics count exceeds cap"));
        }
        for k in frame.metrics.keys() {
            if k.len() > MAX_IDENTIFIER_BYTES {
                return Err(crate::edge::inv_arg(
                    "frame metric key exceeds maximum length",
                ));
            }
        }

        let ts = frame.timestamp_ms;
        let frame_bytes = frame.estimated_bytes();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        self.frames_ingested = self.frames_ingested.saturating_add(1);
        self.bytes_ingested = self.bytes_ingested.saturating_add(frame_bytes as u64);

        // Step 0: Finalize any open post-trigger clips whose capture window already ended strictly
        // before this frame arrived (errors are isolated per clip).
        if !self.pending_clips.is_empty() {
            self.finalize_clips_matching(false, &mut |clip| clip.post_end_ms < ts);
        }

        // Update fresh CAN bus ego speed cache (ignore older out-of-order CAN samples).
        if frame.modality == FrameModality::CanBus
            && let Some(&spd) = frame.metrics.get("ego_speed_mps")
            && spd.is_finite()
            && self
                .last_can_ego_speed
                .is_none_or(|(prev_ts, _)| ts >= prev_ts)
        {
            self.last_can_ego_speed = Some((ts, spd));
        }

        // Advance rolling horizon watermark and evict expired frames (including out-of-order entries).
        let newest_ts = match self.max_seen_ts_ms {
            Some(prev) => prev.max(ts),
            None => ts,
        };
        self.max_seen_ts_ms = Some(newest_ts);
        let duration_cutoff = newest_ts.saturating_sub(self.config.max_ring_duration_ms);
        self.evict_expired_ring_frames(duration_cutoff);

        // Wrap frame once in Arc so ring + any active/new clips share zero-copy payload pointers.
        let frame_arc = Arc::new(frame);
        let is_oversized = frame_bytes > self.config.max_ring_bytes;

        // Enforce strict ring memory & staleness bounds BEFORE pushing so ring_bytes never exceeds cap.
        if is_oversized {
            self.frames_dropped_oversized = self.frames_dropped_oversized.saturating_add(1);
        } else if ts < duration_cutoff {
            self.frames_evicted_duration = self.frames_evicted_duration.saturating_add(1);
        } else {
            while self.ring_bytes.saturating_add(frame_bytes) > self.config.max_ring_bytes {
                if let Some(evicted) = self.ring.pop_front() {
                    self.ring_bytes = self.ring_bytes.saturating_sub(evicted.byte_size);
                    self.frames_evicted_bytes = self.frames_evicted_bytes.saturating_add(1);
                } else {
                    break;
                }
            }
            if self
                .ring
                .back()
                .is_some_and(|back| ts < back.frame.timestamp_ms)
            {
                self.ring_has_ooo = true;
            }
            self.ring.push_back(RingEntry {
                seq,
                byte_size: frame_bytes,
                frame: Arc::clone(&frame_arc),
            });
            self.ring_bytes = self.ring_bytes.saturating_add(frame_bytes);
            if self.ring_bytes > self.ring_peak_bytes {
                self.ring_peak_bytes = self.ring_bytes;
            }
        }

        let max_pending_bytes = self.max_pending_bytes();

        // Step 1: Append non-oversized frame to currently armed post-trigger clips, force-finalizing
        // any clip that reaches its frame or byte cap instead of OOMing or failing later.
        if !is_oversized && !self.pending_clips.is_empty() {
            let mut full_indices = Vec::new();
            for (idx, clip) in self.pending_clips.iter_mut().enumerate() {
                if ts >= clip.window_start_ms && ts <= clip.post_end_ms {
                    let would_overflow = clip.frames.len() >= MAX_CLIP_FRAMES
                        || (!clip.frames.is_empty()
                            && clip.estimated_bytes.saturating_add(frame_bytes)
                                > max_pending_bytes);
                    if would_overflow {
                        full_indices.push(idx);
                    } else if frame_bytes <= max_pending_bytes
                        && insert_unique_u64(&mut clip.seen_seqs, seq)
                    {
                        clip.frames.push((seq, Arc::clone(&frame_arc)));
                        clip.estimated_bytes = clip.estimated_bytes.saturating_add(frame_bytes);
                    }
                }
            }
            if !full_indices.is_empty() {
                let mut cursor = 0usize;
                let mut fpos = 0usize;
                self.finalize_clips_matching(true, &mut |_| {
                    let hit = fpos < full_indices.len() && full_indices[fpos] == cursor;
                    if hit {
                        fpos += 1;
                    }
                    cursor += 1;
                    hit
                });
            }
        }

        // Step 2: Evaluate all active fleet trigger rules inline.
        // Fast-path: raw sensor frames with empty metrics (and not ShadowPolicyOutput) cannot
        // satisfy or mutate any TriggerCondition.
        let mut fired_events = Vec::new();
        let should_eval = !frame_arc.metrics.is_empty()
            || frame_arc.modality == FrameModality::ShadowPolicyOutput;

        if should_eval {
            let can_speed = self.last_can_ego_speed;
            let mut matched_specs: Vec<(String, u64, String, u8, i64, i64)> = Vec::new();

            if let Some(policy) = &self.active_policy {
                for (rule_idx, rule) in policy.rules.iter().enumerate() {
                    let state = &mut self.rule_states[rule_idx];
                    let mut node_cursor = 0usize;
                    let matched = eval_condition(
                        &rule.condition,
                        &frame_arc,
                        can_speed,
                        state,
                        &mut node_cursor,
                    );
                    if !matched {
                        continue;
                    }

                    // Cooldown enforcement (symmetric abs_diff defeats out-of-order jitter bypass).
                    if let Some(last_ts) = state.last_fired_ms
                        && ts.abs_diff(last_ts) < rule.cooldown_ms as u64
                    {
                        self.triggers_suppressed_cooldown =
                            self.triggers_suppressed_cooldown.saturating_add(1);
                        continue;
                    }

                    // Sliding 1-hour rate limit enforcement (retain handles out-of-order timestamps).
                    let hour_cutoff = ts.saturating_sub(ONE_HOUR_MS);
                    state.hourly_fires.retain(|&t| t >= hour_cutoff);
                    if rule.max_clips_per_hour == 0
                        || state.hourly_fires.len() >= rule.max_clips_per_hour as usize
                    {
                        self.triggers_suppressed_rate_limit =
                            self.triggers_suppressed_rate_limit.saturating_add(1);
                        continue;
                    }

                    state.last_fired_ms = Some(match state.last_fired_ms {
                        Some(prev) => prev.max(ts),
                        None => ts,
                    });
                    state.hourly_fires.push(ts);
                    matched_specs.push((
                        policy.policy_id.clone(),
                        policy.version,
                        rule.rule_id.clone(),
                        rule.priority,
                        rule.pre_trigger_ms,
                        rule.post_trigger_ms,
                    ));
                }
            }

            let max_pending_clips = self.max_pending_clips();

            for (policy_id, policy_version, rule_id, priority, pre_ms, post_ms) in matched_specs {
                let pre_start_ms = ts.saturating_sub(pre_ms);
                let post_end_ms = ts.saturating_add(post_ms);

                // Check for an overlapping active pending clip to merge into cleanly.
                let mut merge_idx = self.pending_clips.iter().position(|p| {
                    pre_start_ms <= p.post_end_ms && post_end_ms >= p.window_start_ms
                });

                // If the overlapping clip has hit trigger/frame/byte caps, force-finalize it
                // early and start a fresh pending clip so caps are never breached.
                if let Some(idx) = merge_idx {
                    let p = &self.pending_clips[idx];
                    if p.trigger_events.len() >= MAX_CLIP_TRIGGERS
                        || p.frames.len() >= MAX_CLIP_FRAMES
                        || p.estimated_bytes >= max_pending_bytes
                    {
                        let full_clip = self.pending_clips.remove(idx);
                        self.seal_and_enqueue_one(full_clip, true);
                        merge_idx = None;
                    }
                }

                let merged = merge_idx.is_some();
                let event = TriggerEvent {
                    rule_id: rule_id.clone(),
                    policy_id: policy_id.clone(),
                    policy_version,
                    priority,
                    triggered_at_ms: ts,
                    pre_trigger_ms: pre_ms,
                    post_trigger_ms: post_ms,
                    merged_into_active_clip: merged,
                };

                self.triggers_fired = self.triggers_fired.saturating_add(1);

                if let Some(idx) = merge_idx {
                    self.triggers_merged = self.triggers_merged.saturating_add(1);
                    let prev_start = self.pending_clips[idx].window_start_ms;
                    let need_backfill = pre_start_ms < prev_start;

                    let pending = &mut self.pending_clips[idx];
                    if priority < pending.priority {
                        pending.priority = priority;
                        pending.primary_rule_id = rule_id;
                    }
                    pending.window_start_ms = pending.window_start_ms.min(pre_start_ms);
                    pending.post_end_ms = pending.post_end_ms.max(post_end_ms);
                    pending.trigger_events.push(event.clone());

                    // Include triggering frame ONLY if NOT oversized and within pending clip caps.
                    if !is_oversized
                        && pending.frames.len() < MAX_CLIP_FRAMES
                        && pending.estimated_bytes.saturating_add(frame_bytes) <= max_pending_bytes
                        && insert_unique_u64(&mut pending.seen_seqs, seq)
                    {
                        pending.frames.push((seq, Arc::clone(&frame_arc)));
                        pending.estimated_bytes =
                            pending.estimated_bytes.saturating_add(frame_bytes);
                    }
                    if need_backfill {
                        backfill_ring_into_pending(
                            &self.ring,
                            pending,
                            pre_start_ms,
                            ts,
                            max_pending_bytes,
                        );
                    }
                } else {
                    // Enforce strict cap on concurrently armed pending clips by finalizing earliest.
                    while self.pending_clips.len() >= max_pending_clips {
                        self.finalize_earliest_pending_clip();
                    }
                    let mut pending = PendingClip {
                        policy_id,
                        policy_version,
                        primary_rule_id: rule_id,
                        priority,
                        triggered_at_ms: ts,
                        window_start_ms: pre_start_ms,
                        post_end_ms,
                        trigger_events: vec![event.clone()],
                        frames: Vec::new(),
                        seen_seqs: Vec::new(),
                        estimated_bytes: 0,
                    };

                    // Include triggering frame first (if not oversized and within budget), then
                    // snapshot newest pre-trigger ring frames up to pending clip budget.
                    if !is_oversized
                        && frame_bytes <= max_pending_bytes
                        && insert_unique_u64(&mut pending.seen_seqs, seq)
                    {
                        pending.frames.push((seq, Arc::clone(&frame_arc)));
                        pending.estimated_bytes = frame_bytes;
                    }
                    backfill_ring_into_pending(
                        &self.ring,
                        &mut pending,
                        pre_start_ms,
                        ts,
                        max_pending_bytes,
                    );
                    self.pending_clips.push(pending);
                }

                fired_events.push(event);
            }
        }

        // Step 3: Finalize any pending clip whose post-trigger window reached completion at `ts`.
        if !self.pending_clips.is_empty() {
            self.close_completed_clips(ts);
        }

        Ok(fired_events)
    }

    // Fast path for frames that cannot publish a sealed bundle.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn may_seal(&self, frame: &RecorderFrame) -> bool {
        if !self.pending_clips.is_empty() {
            return true;
        }
        if frame.metrics.is_empty() && frame.modality != FrameModality::ShadowPolicyOutput {
            return false;
        }
        self.active_policy.as_ref().is_some_and(|p| {
            // A saturated window can end on the triggering frame. A second rule
            // can also seal a newly armed window if backfill reached either cap.
            frame.timestamp_ms == i64::MAX
                || p.rules.iter().any(|r| r.post_trigger_ms == 0)
                || (p.rules.len() > 1
                    && (self.ring.len() + 1 >= MAX_CLIP_FRAMES
                        || self.ring_bytes.saturating_add(frame.estimated_bytes())
                            >= self.max_pending_bytes()))
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn has_elapsed_clip(&self, now: i64) -> bool {
        self.pending_clips.iter().any(|c| c.post_end_ms <= now)
    }

    /// Finish elapsed windows even when no new sensor frame arrives. The caller
    /// supplies time in the same clock domain as the recorder frames.
    pub fn close_completed_clips(&mut self, now_ms: i64) -> usize {
        let before = self.clips_frozen;
        self.finalize_clips_matching(false, &mut |clip| clip.post_end_ms <= now_ms);
        (self.clips_frozen - before) as usize
    }
    /// Immediately finalize all armed post-trigger clips (e.g. on vehicle shutdown, power-loss
    /// interrupt, or crash recovery), enqueue each sealed [`FrozenClip`] into the priority upload
    /// queue, and return the newly frozen clips. Errors on individual clips are counted in
    /// `seal_errors` without blocking remaining ready clips.
    pub fn flush_pending_clips(&mut self) -> Result<Vec<FrozenClip>> {
        let pending = std::mem::take(&mut self.pending_clips);
        let mut frozen = Vec::with_capacity(pending.len());
        for clip in pending {
            match self.seal_clip(clip, true) {
                Ok(sealed) => {
                    let _ = self.upload_queue.enqueue(sealed.clone());
                    frozen.push(sealed);
                }
                Err(_) => {
                    self.seal_errors = self.seal_errors.saturating_add(1);
                }
            }
        }
        Ok(frozen)
    }

    fn seal_and_enqueue_one(&mut self, clip: PendingClip, forced: bool) {
        match self.seal_clip(clip, forced) {
            Ok(sealed) => {
                let _ = self.upload_queue.enqueue(sealed);
            }
            Err(_) => {
                self.seal_errors = self.seal_errors.saturating_add(1);
            }
        }
    }

    #[inline(never)]
    fn finalize_earliest_pending_clip(&mut self) {
        if self.pending_clips.is_empty() {
            return;
        }
        let mut earliest_idx = 0usize;
        for (i, c) in self.pending_clips.iter().enumerate().skip(1) {
            if c.post_end_ms < self.pending_clips[earliest_idx].post_end_ms {
                earliest_idx = i;
            }
        }
        let clip = self.pending_clips.remove(earliest_idx);
        self.seal_and_enqueue_one(clip, true);
    }

    #[inline(never)]
    fn finalize_clips_matching(&mut self, forced: bool, predicate: &mut dyn FnMut(&PendingClip) -> bool) {
        let mut ready = Vec::new();
        let mut still_open = Vec::with_capacity(self.pending_clips.len());
        for clip in self.pending_clips.drain(..) {
            if predicate(&clip) {
                ready.push(clip);
            } else {
                still_open.push(clip);
            }
        }
        self.pending_clips = still_open;
        for clip in ready {
            self.seal_and_enqueue_one(clip, forced);
        }
    }

    #[inline(never)]
    fn seal_clip(&mut self, mut pending: PendingClip, forced: bool) -> Result<FrozenClip> {
        // Canonical chronological ordering even across slightly interleaved multi-sensor arrivals.
        crate::edge::heapsort_by(&mut pending.frames, |(sa, fa), (sb, fb)| {
            fa.timestamp_ms.cmp(&fb.timestamp_ms).then(sa.cmp(sb))
        });

        // Forced seals (shutdown, queue or frame limits) must use the same
        // actual end time in the canonical payload and the upload metadata.
        let window_end_ms = if forced {
            pending
                .frames
                .last()
                .map_or(pending.triggered_at_ms, |(_, f)| f.timestamp_ms)
                .max(pending.window_start_ms)
                .min(pending.post_end_ms)
        } else {
            pending.post_end_ms
        };

        let raw_payload_bytes: usize = pending
            .frames
            .iter()
            .map(|(_, f)| f.payload.len())
            .sum();
        let est_bytes = raw_payload_bytes.saturating_add(pending.frames.len().saturating_mul(32));

        let canonical_meta = CanonicalClipMeta {
            fleet_id: &self.config.fleet_id,
            vehicle_or_node_id: &self.config.vehicle_or_node_id,
            policy_id: &pending.policy_id,
            policy_version: pending.policy_version,
            primary_rule_id: &pending.primary_rule_id,
            priority: pending.priority,
            triggered_at_ms: pending.triggered_at_ms,
            window_start_ms: pending.window_start_ms,
            window_end_ms,
            trigger_events: &pending.trigger_events,
            frame_count: pending.frames.len(),
            estimated_payload_bytes: est_bytes,
        };
        let canonical = serialize_canonical_clip_parts(
            &canonical_meta,
            &mut pending.frames.iter().map(|(_, f)| f.as_ref()),
        )?;

        let clip_id = compute_canonical_clip_id(&canonical);
        let encrypted = self.config.encryption_key.is_some();
        let compressed = self.config.compress_clips;

        let seal_meta = SealHeaderMeta {
            clip_id,
            fleet_id: &self.config.fleet_id,
            vehicle_or_node_id: &self.config.vehicle_or_node_id,
            triggered_at_ms: pending.triggered_at_ms,
            priority: pending.priority,
        };
        let sealed_bytes = seal_canonical_payload(
            canonical,
            &seal_meta,
            self.config.encryption_key.as_ref(),
            compressed,
        )?;

        let mut trigger_rule_ids = Vec::with_capacity(pending.trigger_events.len());
        for ev in &pending.trigger_events {
            if !trigger_rule_ids.iter().any(|r| r == &ev.rule_id) {
                trigger_rule_ids.push(ev.rule_id.clone());
            }
        }

        self.clips_frozen = self.clips_frozen.saturating_add(1);
        if encrypted {
            self.clips_encrypted = self.clips_encrypted.saturating_add(1);
        }
        self.frozen_raw_bytes_total = self
            .frozen_raw_bytes_total
            .saturating_add(raw_payload_bytes as u64);
        self.frozen_sealed_bytes_total = self
            .frozen_sealed_bytes_total
            .saturating_add(sealed_bytes.len() as u64);

        Ok(FrozenClip {
            clip_id,
            fleet_id: self.config.fleet_id.clone(),
            vehicle_or_node_id: self.config.vehicle_or_node_id.clone(),
            policy_id: pending.policy_id,
            policy_version: pending.policy_version,
            primary_rule_id: pending.primary_rule_id,
            trigger_rule_ids,
            priority: pending.priority,
            triggered_at_ms: pending.triggered_at_ms,
            window_start_ms: pending.window_start_ms,
            window_end_ms,
            frame_count: pending.frames.len(),
            raw_payload_bytes,
            encrypted,
            compressed,
            sealed_bytes,
        })
    }

    /// Drain a byte-budgeted priority batch of sealed [`FrozenClip`]s for upload over LTE/Wi-Fi.
    pub fn drain_upload_batch(&mut self, max_bytes: usize) -> Vec<FrozenClip> {
        self.upload_queue.drain_upload_batch(max_bytes)
    }

    /// Drain a byte-budgeted batch restricted to clips with `priority <= max_priority`.
    #[inline(never)]
    pub fn drain_upload_batch_with_max_priority(
        &mut self,
        max_bytes: usize,
        max_priority: u8,
    ) -> Vec<FrozenClip> {
        self.upload_queue
            .drain_upload_batch_with_max_priority(max_bytes, max_priority)
    }

    /// Idempotently acknowledge cloud upload completion of `clip_id`.
    pub fn ack_uploaded(&mut self, clip_id: [u8; 32]) -> bool {
        self.upload_queue.ack_uploaded(clip_id)
    }

    /// Re-enqueue a drained clip after a transient network error.
    pub fn nack_upload(&mut self, clip: FrozenClip) -> EnqueueStatus {
        self.upload_queue.nack_upload(clip)
    }

    /// Reclaim a previously drained in-flight clip by `clip_id` (LTE retry).
    pub fn reclaim_in_flight(&mut self, clip_id: [u8; 32]) -> Option<EnqueueStatus> {
        self.upload_queue.reclaim_in_flight(clip_id)
    }

    /// Borrow the underlying [`UploadQueue`].
    #[inline]
    pub fn upload_queue(&self) -> &UploadQueue {
        &self.upload_queue
    }

    /// Mutably borrow the underlying [`UploadQueue`].
    #[inline]
    pub fn upload_queue_mut(&mut self) -> &mut UploadQueue {
        &mut self.upload_queue
    }

    /// Current number of frames resident in the rolling ring buffer.
    #[inline]
    pub fn ring_len(&self) -> usize {
        self.ring.len()
    }

    /// Current estimated RAM footprint of the rolling ring buffer in bytes.
    #[inline]
    pub fn ring_bytes(&self) -> usize {
        self.ring_bytes
    }

    /// Current rolling time span (`newest_ts - oldest_ts`) in milliseconds.
    #[inline]
    pub fn ring_duration_ms(&self) -> i64 {
        let oldest_ts = if self.ring_has_ooo {
            self.ring.iter().map(|e| e.frame.timestamp_ms).min()
        } else {
            self.ring.front().map(|e| e.frame.timestamp_ms)
        };
        match (oldest_ts, self.ring.back()) {
            (Some(first_ts), Some(last)) => self
                .max_seen_ts_ms
                .unwrap_or(last.frame.timestamp_ms)
                .saturating_sub(first_ts)
                .max(0),
            _ => 0,
        }
    }

    /// Number of post-trigger clip capture windows currently armed and awaiting completion.
    #[inline]
    pub fn pending_clip_count(&self) -> usize {
        self.pending_clips.len()
    }

    /// Return a comprehensive telemetry snapshot for observability & fleet dashboards.
    pub fn stats(&self) -> FlightRecorderStats {
        let uq = self.upload_queue.stats();
        FlightRecorderStats {
            frames_ingested: self.frames_ingested,
            bytes_ingested: self.bytes_ingested,
            frames_evicted_bytes: self.frames_evicted_bytes,
            frames_evicted_duration: self.frames_evicted_duration,
            frames_dropped_oversized: self.frames_dropped_oversized,
            ring_frames_current: self.ring.len(),
            ring_bytes_current: self.ring_bytes,
            ring_peak_bytes: self.ring_peak_bytes,
            triggers_fired: self.triggers_fired,
            triggers_merged: self.triggers_merged,
            triggers_suppressed_cooldown: self.triggers_suppressed_cooldown,
            triggers_suppressed_rate_limit: self.triggers_suppressed_rate_limit,
            clips_frozen: self.clips_frozen,
            clips_encrypted: self.clips_encrypted,
            seal_errors: self.seal_errors,
            frozen_raw_bytes_total: self.frozen_raw_bytes_total,
            frozen_sealed_bytes_total: self.frozen_sealed_bytes_total,
            pending_clips_current: self.pending_clips.len(),
            upload_queue_clips: uq.queued_clips,
            upload_queue_bytes: uq.queued_bytes,
            clips_evicted_low_priority: uq.evicted_low_priority,
            clips_dropped_low_priority: uq.dropped_low_priority,
            clips_dropped_duplicate: uq.dropped_duplicate,
            clips_acked: uq.acked_clips,
        }
    }
}

// ── Inline Trigger Condition Evaluator ───────────────────────────────────────────────────────────

fn eval_condition(
    cond: &TriggerCondition,
    frame: &RecorderFrame,
    last_can_ego_speed: Option<(i64, f64)>,
    state: &mut RuleEvalState,
    node_cursor: &mut usize,
) -> bool {
    let my_node = *node_cursor;
    *node_cursor += 1;

    match cond {
        TriggerCondition::HumanSteeringOverride { min_torque_nm } => {
            let val = frame
                .metrics
                .get("steering_override")
                .or_else(|| frame.metrics.get("steering_torque_nm"))
                .copied();
            match val {
                Some(v) if v.is_finite() => v.abs() >= *min_torque_nm,
                _ => false,
            }
        }
        TriggerCondition::HumanBrakeOverride { min_decel_mps2 } => {
            let val = frame
                .metrics
                .get("brake_override")
                .or_else(|| frame.metrics.get("brake_decel_mps2"))
                .copied();
            match val {
                Some(v) if v.is_finite() => v >= *min_decel_mps2,
                _ => false,
            }
        }
        TriggerCondition::ShadowPolicyDivergence {
            min_l2,
            consecutive_frames,
        } => {
            if let Some(&l2) = frame.metrics.get("shadow_l2_divergence") {
                if l2.is_finite() && l2 >= *min_l2 {
                    let streak = state.streak_mut(my_node);
                    *streak = streak.saturating_add(1);
                    *streak >= (*consecutive_frames).max(1)
                } else {
                    *state.streak_mut(my_node) = 0;
                    false
                }
            } else if frame.modality == FrameModality::ShadowPolicyOutput {
                *state.streak_mut(my_node) = 0;
                false
            } else {
                // Non-shadow frames (e.g., 8-cam / IMU / CAN) preserve existing streak.
                false
            }
        }
        TriggerCondition::TimeToCollisionBelow {
            max_ttc_s,
            min_ego_speed_mps,
        } => {
            let Some(&ttc) = frame.metrics.get("ttc_s") else {
                return false;
            };
            if !ttc.is_finite() || ttc < 0.0 || ttc > *max_ttc_s {
                return false;
            }
            if *min_ego_speed_mps <= 0.0 {
                return true;
            }
            let ego_speed = frame.metrics.get("ego_speed_mps").copied().or_else(|| {
                let (can_ts, can_spd) = last_can_ego_speed?;
                let age = frame.timestamp_ms.saturating_sub(can_ts);
                if (0..=CAN_SPEED_CACHE_TTL_MS).contains(&age) {
                    Some(can_spd)
                } else {
                    None
                }
            });
            match ego_speed {
                Some(spd) if spd.is_finite() => spd >= *min_ego_speed_mps,
                _ => false,
            }
        }
        TriggerCondition::VoiceBargeInBurst {
            count_in_window,
            window_ms,
        } => {
            let is_barge_in = frame
                .metrics
                .get("barge_in_ms")
                .or_else(|| frame.metrics.get("barge_in"))
                .is_some_and(|v| v.is_finite() && *v > 0.0);
            if !is_barge_in {
                return false;
            }
            let q = state.barge_in_mut(my_node);
            q.push(frame.timestamp_ms);
            let cutoff = frame.timestamp_ms.saturating_sub(*window_ms);
            q.retain(|&t| t >= cutoff);
            let max_keep = (*count_in_window as usize).clamp(1, MAX_BARGE_IN_WINDOW_LEN);
            while q.len() > max_keep {
                if let Some((min_idx, _)) = q.iter().enumerate().min_by_key(|&(_, &t)| t) {
                    q.swap_remove(min_idx);
                } else {
                    break;
                }
            }
            q.len() >= (*count_in_window).max(1) as usize
        }
        TriggerCondition::MetricThreshold { metric, op, value } => frame
            .metrics
            .get(metric)
            .copied()
            .is_some_and(|actual| op.eval(actual, *value)),
        TriggerCondition::CompoundAnd(children) => {
            // Evaluate ALL children so stateful subconditions (e.g., ShadowPolicyDivergence)
            // never miss streak updates due to short-circuiting.
            let mut all_ok = !children.is_empty();
            for child in children {
                let child_ok = eval_condition(child, frame, last_can_ego_speed, state, node_cursor);
                all_ok &= child_ok;
            }
            all_ok
        }
        TriggerCondition::CompoundOr(children) => {
            let mut any_ok = false;
            for child in children {
                let child_ok = eval_condition(child, frame, last_can_ego_speed, state, node_cursor);
                any_ok |= child_ok;
            }
            any_ok
        }
    }
}

// ── Unit Tests (executed under both `full` and `--no-default-features --features edge`) ──────────

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> EdgeEncryptionKey {
        EdgeEncryptionKey::from_bytes([0x42u8; 32])
    }

    fn metric_rule(metric: &str, pre_trigger_ms: i64) -> TriggerRule {
        TriggerRule {
            rule_id: format!("rule-{metric}"),
            condition: TriggerCondition::MetricThreshold {
                metric: metric.into(),
                op: ThresholdOp::Gt,
                value: 0.0,
            },
            priority: 1,
            pre_trigger_ms,
            post_trigger_ms: 1_000,
            cooldown_ms: 0,
            max_clips_per_hour: 60,
        }
    }

    fn recorder_with_rules(rules: Vec<TriggerRule>) -> EdgeFlightRecorder {
        let mut rec = EdgeFlightRecorder::new(FlightRecorderConfig::default()).unwrap();
        rec.deploy_trigger_policy(TriggerPolicy::new("backfill", 1, rules).unwrap()).unwrap();
        rec
    }

    #[test]
    fn backfill_of_a_full_ring_is_not_quadratic() {
        const FRAMES: i64 = 300_000;
        let mut rec = recorder_with_rules(vec![metric_rule("t", 60_000)]);
        for i in 0..FRAMES {
            rec.ingest_frame(RecorderFrame::new(i / 5, FrameModality::Imu, Vec::new())).unwrap();
        }
        let trigger =
            RecorderFrame::new(60_000, FrameModality::CanBus, Vec::new()).with_metric("t", 1.0);
        let start = std::time::Instant::now();
        assert_eq!(rec.ingest_frame(trigger).unwrap().len(), 1);
        let elapsed = start.elapsed();
        assert_eq!(rec.pending_clips.len(), 1);
        let clip = &rec.pending_clips[0];
        assert_eq!(clip.frames.len(), FRAMES as usize + 1);
        assert_eq!(clip.seen_seqs.len(), FRAMES as usize + 1);
        assert!(clip.seen_seqs.is_sorted_by(|a, b| a < b));
        assert!(elapsed < std::time::Duration::from_secs(2), "backfill took {elapsed:?}");
    }

    #[test]
    fn merged_backfill_keeps_each_frame_once() {
        let mut rec = recorder_with_rules(vec![metric_rule("a", 100), metric_rule("b", 5_000)]);
        for ts in (0..=6_000).step_by(100) {
            rec.ingest_frame(RecorderFrame::new(ts, FrameModality::Imu, vec![1])).unwrap();
        }
        let can = |ts: i64, metric: &str| {
            RecorderFrame::new(ts, FrameModality::CanBus, vec![2]).with_metric(metric, 1.0)
        };
        rec.ingest_frame(can(6_000, "a")).unwrap();
        rec.ingest_frame(RecorderFrame::new(6_100, FrameModality::Imu, vec![1])).unwrap();
        rec.ingest_frame(can(6_200, "b")).unwrap();
        assert_eq!(rec.pending_clips.len(), 1);
        let clip = &rec.pending_clips[0];
        assert!(clip.seen_seqs.is_sorted_by(|a, b| a < b));
        assert_eq!(clip.seen_seqs.len(), clip.frames.len());
        let mut times: Vec<i64> = clip.frames.iter().map(|(_, f)| f.timestamp_ms).collect();
        times.sort_unstable();
        let mut want: Vec<i64> = (1_200..=6_100).step_by(100).collect();
        want.extend([6_000, 6_200]);
        want.sort_unstable();
        assert_eq!(times, want);
    }

    #[test]
    fn unit_ring_strict_memory_and_duration_bounds() {
        let cfg = FlightRecorderConfig {
            vehicle_or_node_id: "veh-unit-01".into(),
            fleet_id: "fleet-unit".into(),
            max_ring_bytes: 2_048,
            max_ring_duration_ms: 500,
            max_frozen_clips: 8,
            max_upload_queue_bytes: 64 * 1024,
            encryption_key: None,
            compress_clips: true,
        };
        let mut rec = EdgeFlightRecorder::new(cfg).unwrap();
        for i in 0..200i64 {
            let frame = RecorderFrame::new(i * 20, FrameModality::Imu, vec![0xAB; 128]);
            rec.ingest_frame(frame).unwrap();
            assert!(rec.ring_bytes() <= 2_048);
            assert!(rec.ring_duration_ms() <= 500);
        }
        // Oversized single frame must never breach max_ring_bytes.
        let huge = RecorderFrame::new(5_000, FrameModality::Camera(0), vec![0xFF; 4_096]);
        rec.ingest_frame(huge).unwrap();
        assert!(rec.ring_bytes() <= 2_048);
        assert_eq!(rec.stats().frames_dropped_oversized, 1);
    }

    #[test]
    fn unit_shadow_divergence_interleaved_and_encrypted_roundtrip() {
        let key = test_key();
        let cfg = FlightRecorderConfig {
            vehicle_or_node_id: "humanoid-7".into(),
            fleet_id: "fleet-shadow".into(),
            max_ring_bytes: 1024 * 1024,
            max_ring_duration_ms: 30_000,
            max_frozen_clips: 16,
            max_upload_queue_bytes: 4 * 1024 * 1024,
            encryption_key: Some(key.clone()),
            compress_clips: false,
        };
        let mut rec = EdgeFlightRecorder::new(cfg).unwrap();
        let policy = TriggerPolicy::new(
            "shadow-v1",
            1,
            vec![TriggerRule {
                rule_id: "shadow-div-3".into(),
                condition: TriggerCondition::ShadowPolicyDivergence {
                    min_l2: 1.5,
                    consecutive_frames: 3,
                },
                priority: 1,
                pre_trigger_ms: 200,
                post_trigger_ms: 100,
                cooldown_ms: 1_000,
                max_clips_per_hour: 10,
            }],
        )
        .unwrap();
        rec.deploy_trigger_policy(policy).unwrap();

        let canary = b"SECRET-CANARY-ROBOTIC-CAMERA-FRAME-9911";
        for step in 0..10i64 {
            let ts = step * 50;
            // Interleaved raw camera frame with no metrics
            rec.ingest_frame(RecorderFrame::new(
                ts,
                FrameModality::Camera(0),
                canary.to_vec(),
            ))
            .unwrap();
            if (2..=4).contains(&step) {
                let evs = rec
                    .ingest_frame(
                        RecorderFrame::new(ts + 10, FrameModality::ShadowPolicyOutput, b"sh".to_vec())
                            .with_metric("shadow_l2_divergence", 2.1),
                    )
                    .unwrap();
                if step == 4 {
                    assert_eq!(evs.len(), 1);
                    assert_eq!(evs[0].rule_id, "shadow-div-3");
                } else {
                    assert!(evs.is_empty());
                }
            }
        }

        let batch = rec.drain_upload_batch(10 * 1024 * 1024);
        assert_eq!(batch.len(), 1);
        let clip = &batch[0];
        assert!(clip.encrypted);
        // Zero plaintext canary leakage in sealed bytes
        assert!(
            !clip
                .sealed_bytes
                .windows(canary.len())
                .any(|w| w == canary)
        );
        assert!(
            !clip
                .sealed_bytes
                .windows(b"humanoid-7".len())
                .any(|w| w == b"humanoid-7")
        );

        let decoded = clip.decode(Some(&key)).unwrap();
        assert_eq!(decoded.clip_id, clip.clip_id);
        assert_eq!(decoded.primary_rule_id, "shadow-div-3");
        assert!(decoded.frames.iter().all(|f| f.timestamp_ms >= 10 && f.timestamp_ms <= 310));
        assert!(rec.ack_uploaded(clip.clip_id));
        assert!(!rec.ack_uploaded(clip.clip_id));
    }

    #[test]
    fn unit_nesting_depth_dos_guard_and_signed_policy_rollback() {
        let mut cond = TriggerCondition::MetricThreshold {
            metric: "hallucination_score".into(),
            op: ThresholdOp::Ge,
            value: 0.9,
        };
        for _ in 0..8 {
            cond = TriggerCondition::CompoundAnd(vec![cond]);
        }
        assert_eq!(cond.depth(), 9);
        assert!(cond.validate().is_err());

        let valid_rule = TriggerRule {
            rule_id: "r1".into(),
            condition: TriggerCondition::HumanBrakeOverride { min_decel_mps2: 5.0 },
            priority: 0,
            pre_trigger_ms: 1_000,
            post_trigger_ms: 1_000,
            cooldown_ms: 500,
            max_clips_per_hour: 20,
        };
        let mut p1 = TriggerPolicy::new("fleet-pol", 2, vec![valid_rule.clone()]).unwrap();
        p1.sign(b"fleet-hmac-secret-key-2026").unwrap();

        let mut rec = EdgeFlightRecorder::new(FlightRecorderConfig::default()).unwrap();
        assert!(
            rec.deploy_signed_trigger_policy(p1.clone(), b"wrong-key")
                .is_err()
        );
        rec.deploy_signed_trigger_policy(p1, b"fleet-hmac-secret-key-2026")
            .unwrap();

        let mut p_old = TriggerPolicy::new("fleet-pol", 1, vec![valid_rule]).unwrap();
        p_old.sign(b"fleet-hmac-secret-key-2026").unwrap();
        assert!(
            rec.deploy_signed_trigger_policy(p_old, b"fleet-hmac-secret-key-2026")
                .is_err()
        );
    }

    #[test]
    fn unit_key_redaction_and_zeroization() {
        let k = test_key();
        assert_eq!(format!("{k:?}"), "EdgeEncryptionKey([REDACTED])");
        let k2 = EdgeEncryptionKey::from_hex(
            "4242424242424242424242424242424242424242424242424242424242424242",
        )
        .unwrap();
        assert_eq!(k, k2);
    }
}
