//! **`MINE SCENARIOS` Multimodal Hard-Scenario & Disengagement Mining Engine**
//! **+ Zero-Dependency Apache Arrow IPC, LeRobot v3 & WebDataset Exporters.**
//!
//! Combines across fleet-scale driving, robotics, and voice-AI episodes:
//! 1. **Kinematic / CAN / Voice trigger predicates** (`TtcBelow`, `HumanDisengagement`,
//!    `HardBrakeG`, `SteeringTorqueSpike`, `VoiceBargeInLatencyAboveMs`, `CustomMetricThreshold`).
//! 2. **`O(1)` 3D Spatial AABB & Radius pruning** via `PC01` headers (without decompressing LiDAR!).
//! 3. **Dense embedding cosine similarity filtering** over vision/audio/multimodal representations.
//! 4. **Pre/Post clip extraction windows** (`±pre_window_ms / +post_window_ms`) with automatic
//!    overlap merging and composite severity + similarity ranking.
//! 5. **Strict multi-tenant isolation** and deterministic parallel multi-episode execution via
//!    `std::thread::scope`.
//! 6. **Direct Exporters** with zero external tools:
//!    - **Apache Arrow IPC Stream** (`export_clips_arrow_ipc` / `read_clips_arrow_ipc`)
//!    - **LeRobot v3 Episode Manifest** (`export_lerobot_v3_manifest`)
//!    - **WebDataset POSIX ustar `.tar` Shard** (`export_webdataset_tar`)

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::sync::Arc;
use std::time::Instant;

use arrow_array::builder::{
    BooleanBuilder, Float64Builder, Int64Builder, StringBuilder, UInt32Builder,
};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::StreamWriter as ArrowIpcStreamWriter;
use arrow_schema::{DataType, Field, Schema};

use crate::codec::json::JsonValue;
use crate::codec::pointcloud::{
    self, PointCloudHeader, distance_3d, min_distance_to_bbox, point_within_bbox, st_within_bbox,
};
use crate::error::{DbError, Result};

/// Comparison operator for [`ScenarioPredicate::CustomMetricThreshold`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
}

impl MetricOp {
    #[inline]
    pub fn eval(self, lhs: f64, rhs: f64) -> bool {
        if !lhs.is_finite() || !rhs.is_finite() {
            return false;
        }
        match self {
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Gt => lhs > rhs,
            Self::Ge => lhs >= rhs,
            Self::Eq => (lhs - rhs).abs() <= 1e-12,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Eq => "=",
        }
    }
}

/// Kinematic, CAN-bus, safety, or Voice-AI trigger predicate for `MINE SCENARIOS`.
#[derive(Debug, Clone, PartialEq)]
pub enum ScenarioPredicate {
    /// Triggers when Time-To-Collision (`ttc_sec`) is strictly below `threshold_sec`.
    TtcBelow(f64),
    /// Triggers when a human safety driver / operator disengaged autonomy.
    HumanDisengagement,
    /// Triggers when deceleration (`brake_g`, positive in G) is `>= threshold_g`.
    HardBrakeG(f64),
    /// Triggers when `|steering_torque_nm| >= threshold_nm`.
    SteeringTorqueSpike(f64),
    /// Triggers when Voice AI barge-in interruption latency exceeds `threshold_ms`.
    VoiceBargeInLatencyAboveMs(f64),
    /// Triggers when a custom scalar metric satisfies `metric <op> value`.
    CustomMetricThreshold {
        metric: String,
        op: MetricOp,
        value: f64,
    },
}

impl ScenarioPredicate {
    /// Stable trigger category key used in fleet statistics and exported manifests.
    pub fn kind_name(&self) -> String {
        match self {
            Self::TtcBelow(_) => "ttc_below".into(),
            Self::HumanDisengagement => "human_disengagement".into(),
            Self::HardBrakeG(_) => "hard_brake_g".into(),
            Self::SteeringTorqueSpike(_) => "steering_torque_spike".into(),
            Self::VoiceBargeInLatencyAboveMs(_) => "voice_barge_in_latency".into(),
            Self::CustomMetricThreshold { metric, .. } => format!("custom:{metric}"),
        }
    }

    /// Evaluate predicate on a single frame; returns `Some(severity_contribution)` when matched.
    fn evaluate(&self, frame: &ScenarioFrame) -> Option<f64> {
        match self {
            Self::TtcBelow(thresh) => {
                let ttc = frame.ttc_sec?;
                if ttc.is_finite() && ttc >= 0.0 && ttc < *thresh {
                    let ratio = ((*thresh - ttc) / thresh.max(1e-6)).clamp(0.0, 1.0);
                    Some(1.0 + 2.0 * ratio)
                } else {
                    None
                }
            }
            Self::HumanDisengagement => {
                if frame.human_disengagement {
                    Some(2.5)
                } else {
                    None
                }
            }
            Self::HardBrakeG(thresh) => {
                let g = frame.brake_g?;
                if g.is_finite() && g >= *thresh {
                    let excess = ((g - *thresh) / thresh.max(0.1)).clamp(0.0, 2.0);
                    Some(1.0 + excess)
                } else {
                    None
                }
            }
            Self::SteeringTorqueSpike(thresh) => {
                let tq = frame.steering_torque_nm?.abs();
                if tq.is_finite() && tq >= *thresh {
                    let excess = ((tq - *thresh) / thresh.max(0.1)).clamp(0.0, 2.0);
                    Some(1.0 + 0.8 * excess)
                } else {
                    None
                }
            }
            Self::VoiceBargeInLatencyAboveMs(thresh) => {
                let lat = frame.voice_barge_in_latency_ms?;
                if lat.is_finite() && lat > *thresh {
                    let excess = ((lat - *thresh) / thresh.max(1.0)).clamp(0.0, 2.0);
                    Some(1.0 + excess)
                } else {
                    None
                }
            }
            Self::CustomMetricThreshold { metric, op, value } => {
                let v = *frame.custom_metrics.get(metric)?;
                if op.eval(v, *value) {
                    Some(1.0)
                } else {
                    None
                }
            }
        }
    }
}

/// How multiple [`ScenarioPredicate`] entries are combined per frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PredicateMatchMode {
    /// Match frame if ANY predicate triggers (standard hard-scenario recall).
    #[default]
    Any,
    /// Match frame only if ALL predicates trigger simultaneously (conjunction).
    All,
}

/// 3D spatial filter evaluated in `O(1)` directly on `PC01` headers (or `ego_position_xyz`).
#[derive(Debug, Clone, PartialEq)]
pub enum SpatialConstraint {
    /// Cloud AABB intersects `[min_xyz, max_xyz]` (`st_within_bbox`) or ego position lies inside.
    WithinBbox { min_xyz: [f32; 3], max_xyz: [f32; 3] },
    /// Cloud AABB is within `radius_m` of `center_xyz` (`min_distance_to_bbox <= radius_m`).
    WithinRadius { center_xyz: [f32; 3], radius_m: f64 },
}

impl SpatialConstraint {
    fn matches_frame(&self, frame: &ScenarioFrame) -> bool {
        // Resolve PC01 header in O(1) without decompressing the point cloud
        let pc_hdr: Option<PointCloudHeader> = if let Some(ref hdr) = frame.pointcloud_header {
            Some(hdr.clone())
        } else if let Some(ref raw) = frame.pointcloud_pc01_bytes {
            pointcloud::inspect_header(raw).ok()
        } else {
            None
        };

        match self {
            Self::WithinBbox { min_xyz, max_xyz } => {
                if let Some(hdr) = pc_hdr {
                    if hdr.point_count == 0 {
                        return false;
                    }
                    st_within_bbox(hdr.min_xyz, hdr.max_xyz, *min_xyz, *max_xyz)
                } else if let Some(ego) = frame.ego_position_xyz {
                    point_within_bbox(ego, *min_xyz, *max_xyz)
                } else {
                    false
                }
            }
            Self::WithinRadius {
                center_xyz,
                radius_m,
            } => {
                if let Some(hdr) = pc_hdr {
                    if hdr.point_count == 0 {
                        return false;
                    }
                    min_distance_to_bbox(*center_xyz, hdr.min_xyz, hdr.max_xyz) <= *radius_m
                } else if let Some(ego) = frame.ego_position_xyz {
                    let d = distance_3d(ego, *center_xyz);
                    d.is_finite() && d <= *radius_m
                } else {
                    false
                }
            }
        }
    }
}

/// Multimodal dense embedding cosine similarity constraint (`cosine >= min_cosine_similarity`).
#[derive(Debug, Clone, PartialEq)]
pub struct EmbeddingConstraint {
    pub query_embedding: Vec<f32>,
    pub min_cosine_similarity: f64,
}

/// One synchronized frame inside a [`ScenarioEpisode`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ScenarioFrame {
    pub frame_index: u32,
    pub timestamp_ns: u64,
    pub ttc_sec: Option<f64>,
    pub human_disengagement: bool,
    /// Braking deceleration magnitude in G (positive = braking, e.g., `0.75`).
    pub brake_g: Option<f64>,
    pub steering_torque_nm: Option<f64>,
    pub voice_barge_in_latency_ms: Option<f64>,
    pub ego_position_xyz: Option<[f32; 3]>,
    /// Pre-parsed 88-byte `PC01` header for zero-copy `O(1)` spatial pruning.
    pub pointcloud_header: Option<PointCloudHeader>,
    /// Optional raw `PC01` bytes (header inspected in `O(1)` without decompression).
    pub pointcloud_pc01_bytes: Option<Vec<u8>>,
    /// Vision / audio / multimodal embedding vector.
    pub embedding: Option<Vec<f32>>,
    pub custom_metrics: BTreeMap<String, f64>,
    /// Optional media/camera blob references (e.g., `"/cam/front" -> "blake3:..."`).
    pub camera_refs: BTreeMap<String, String>,
    pub attributes: BTreeMap<String, JsonValue>,
}

/// Complete driving, robotics, or voice-AI episode scanned by `MINE SCENARIOS`.
#[derive(Debug, Clone, PartialEq)]
pub struct ScenarioEpisode {
    pub episode_id: String,
    pub tenant_id: String,
    pub vehicle_or_robot_id: String,
    pub task_instruction: String,
    pub start_time_ns: u64,
    pub end_time_ns: u64,
    pub frames: Vec<ScenarioFrame>,
}

/// Full declarative `MINE SCENARIOS` query specification.
#[derive(Debug, Clone, PartialEq)]
pub struct ScenarioQuery {
    pub predicates: Vec<ScenarioPredicate>,
    pub match_mode: PredicateMatchMode,
    pub spatial: Option<SpatialConstraint>,
    pub embedding: Option<EmbeddingConstraint>,
    /// Clip context extracted BEFORE trigger timestamp (milliseconds, e.g., `5_000`).
    pub pre_window_ms: u64,
    /// Clip context extracted AFTER trigger timestamp (milliseconds, e.g., `5_000`).
    pub post_window_ms: u64,
    /// Strict tenant isolation filter (`None` scans all tenants; `Some(t)` scans ONLY `t`).
    pub tenant_id: Option<String>,
    /// Optional top-K clip cap after composite severity + similarity ranking.
    pub max_clips: Option<usize>,
    /// Worker thread count for parallel multi-episode mining (`None` = auto CPU count).
    pub num_threads: Option<usize>,
}

impl Default for ScenarioQuery {
    fn default() -> Self {
        Self {
            predicates: Vec::new(),
            match_mode: PredicateMatchMode::Any,
            spatial: None,
            embedding: None,
            pre_window_ms: 5_000,
            post_window_ms: 5_000,
            tenant_id: None,
            max_clips: None,
            num_threads: None,
        }
    }
}

/// A merged, ranked hard-scenario clip window extracted from an episode.
#[derive(Debug, Clone, PartialEq)]
pub struct MinedScenarioClip {
    pub clip_id: String,
    pub episode_id: String,
    pub tenant_id: String,
    pub vehicle_or_robot_id: String,
    pub task_instruction: String,
    pub clip_start_ns: u64,
    pub clip_end_ns: u64,
    pub peak_trigger_ns: u64,
    pub start_frame_idx: u32,
    pub end_frame_idx: u32,
    /// Number of source frames in the time window, which may differ from index span.
    pub frame_count: u32,
    pub trigger_count: u32,
    pub severity_score: f64,
    pub similarity_score: f64,
    pub composite_score: f64,
    pub matched_triggers: Vec<String>,
    pub min_ttc_sec: Option<f64>,
    pub has_disengagement: bool,
    pub max_brake_g: Option<f64>,
    pub max_steering_torque_nm: Option<f64>,
    pub max_barge_in_latency_ms: Option<f64>,
    pub camera_refs: BTreeMap<String, String>,
}

impl MinedScenarioClip {
    #[inline]
    pub fn duration_ms(&self) -> f64 {
        (self.clip_end_ns.saturating_sub(self.clip_start_ns) as f64) / 1_000_000.0
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("clip_id".into(), JsonValue::String(self.clip_id.clone()));
        m.insert(
            "episode_id".into(),
            JsonValue::String(self.episode_id.clone()),
        );
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "vehicle_or_robot_id".into(),
            JsonValue::String(self.vehicle_or_robot_id.clone()),
        );
        m.insert(
            "task_instruction".into(),
            JsonValue::String(self.task_instruction.clone()),
        );
        m.insert(
            "clip_start_ns".into(),
            JsonValue::Int(self.clip_start_ns as i64),
        );
        m.insert("clip_end_ns".into(), JsonValue::Int(self.clip_end_ns as i64));
        m.insert(
            "peak_trigger_ns".into(),
            JsonValue::Int(self.peak_trigger_ns as i64),
        );
        m.insert("duration_ms".into(), JsonValue::Float(self.duration_ms()));
        m.insert(
            "start_frame_idx".into(),
            JsonValue::Int(self.start_frame_idx as i64),
        );
        m.insert(
            "end_frame_idx".into(),
            JsonValue::Int(self.end_frame_idx as i64),
        );
        m.insert("frame_count".into(), JsonValue::Int(self.frame_count as i64));
        m.insert(
            "trigger_count".into(),
            JsonValue::Int(self.trigger_count as i64),
        );
        m.insert(
            "severity_score".into(),
            JsonValue::Float(self.severity_score),
        );
        m.insert(
            "similarity_score".into(),
            JsonValue::Float(self.similarity_score),
        );
        m.insert(
            "composite_score".into(),
            JsonValue::Float(self.composite_score),
        );
        m.insert(
            "matched_triggers".into(),
            JsonValue::Array(
                self.matched_triggers
                    .iter()
                    .map(|t| JsonValue::String(t.clone()))
                    .collect(),
            ),
        );
        if let Some(v) = self.min_ttc_sec {
            m.insert("min_ttc_sec".into(), JsonValue::Float(v));
        }
        m.insert(
            "has_disengagement".into(),
            JsonValue::Bool(self.has_disengagement),
        );
        if let Some(v) = self.max_brake_g {
            m.insert("max_brake_g".into(), JsonValue::Float(v));
        }
        if let Some(v) = self.max_steering_torque_nm {
            m.insert("max_steering_torque_nm".into(), JsonValue::Float(v));
        }
        if let Some(v) = self.max_barge_in_latency_ms {
            m.insert("max_barge_in_latency_ms".into(), JsonValue::Float(v));
        }
        JsonValue::Object(m)
    }
}

/// Fleet-wide trigger statistics returned alongside mined clips.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FleetTriggerStats {
    pub episodes_scanned: usize,
    pub episodes_skipped_tenant: usize,
    pub episodes_matched: usize,
    pub frames_scanned: usize,
    pub frames_spatial_pruned: usize,
    pub frames_embedding_pruned: usize,
    pub raw_triggers_total: usize,
    pub merged_clips_total: usize,
    pub trigger_counts_by_type: BTreeMap<String, usize>,
    pub disengagement_rate_per_episode: f64,
    pub mean_composite_score: f64,
    pub elapsed_us: u64,
}

/// Complete result of [`mine_scenarios`].
#[derive(Debug, Clone, PartialEq)]
pub struct ScenarioMiningReport {
    pub clips: Vec<MinedScenarioClip>,
    pub stats: FleetTriggerStats,
}

// ============================================================================
// 1. Core Mining Engine (Deterministic Parallel Execution + Window Merging)
// ============================================================================

#[inline]
fn cosine_similarity_with_norm(a: &[f32], b: &[f32], norm_b: f64) -> Option<f64> {
    if a.len() != b.len() || a.is_empty() || norm_b <= 1e-12 {
        return None;
    }
    let mut dot = 0.0f64;
    let mut norm_a_sq = 0.0f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        let xf = x as f64;
        let yf = y as f64;
        dot += xf * yf;
        norm_a_sq += xf * xf;
    }
    let norm_a = norm_a_sq.sqrt();
    if norm_a <= 1e-12 {
        return None;
    }
    Some((dot / (norm_a * norm_b)).clamp(-1.0, 1.0))
}

fn validate_query(query: &ScenarioQuery) -> Result<Option<f64>> {
    for p in &query.predicates {
        match p {
            ScenarioPredicate::TtcBelow(v)
            | ScenarioPredicate::HardBrakeG(v)
            | ScenarioPredicate::SteeringTorqueSpike(v)
            | ScenarioPredicate::VoiceBargeInLatencyAboveMs(v) => {
                if !v.is_finite() || *v < 0.0 {
                    return Err(DbError::InvalidArgument(
                        "ScenarioPredicate physical threshold must be finite and non-negative"
                            .into(),
                    ));
                }
            }
            ScenarioPredicate::CustomMetricThreshold { value: v, .. } => {
                if !v.is_finite() {
                    return Err(DbError::InvalidArgument(
                        "ScenarioPredicate threshold must be finite".into(),
                    ));
                }
            }
            ScenarioPredicate::HumanDisengagement => {}
        }
    }
    if let Some(ref sp) = query.spatial {
        match sp {
            SpatialConstraint::WithinBbox { min_xyz, max_xyz } => {
                for i in 0..3 {
                    if !min_xyz[i].is_finite() || !max_xyz[i].is_finite() || min_xyz[i] > max_xyz[i]
                    {
                        return Err(DbError::InvalidArgument(
                            "SpatialConstraint::WithinBbox has invalid or inverted bounds".into(),
                        ));
                    }
                }
            }
            SpatialConstraint::WithinRadius {
                center_xyz,
                radius_m,
            } => {
                if !radius_m.is_finite()
                    || *radius_m < 0.0
                    || !center_xyz.iter().all(|c| c.is_finite())
                {
                    return Err(DbError::InvalidArgument(
                        "SpatialConstraint::WithinRadius has invalid center or radius".into(),
                    ));
                }
            }
        }
    }
    if let Some(ref emb) = query.embedding {
        if emb.query_embedding.is_empty() {
            return Err(DbError::InvalidArgument(
                "EmbeddingConstraint.query_embedding cannot be empty".into(),
            ));
        }
        if !emb.min_cosine_similarity.is_finite()
            || !(-1.0..=1.0).contains(&emb.min_cosine_similarity)
        {
            return Err(DbError::InvalidArgument(
                "EmbeddingConstraint.min_cosine_similarity must be in [-1.0, 1.0]".into(),
            ));
        }
        let mut sq = 0.0f64;
        for &v in &emb.query_embedding {
            if !v.is_finite() {
                return Err(DbError::InvalidArgument(
                    "EmbeddingConstraint.query_embedding contains non-finite value".into(),
                ));
            }
            sq += (v as f64) * (v as f64);
        }
        let norm = sq.sqrt();
        if norm <= 1e-12 {
            return Err(DbError::InvalidArgument(
                "EmbeddingConstraint.query_embedding cannot be the zero vector".into(),
            ));
        }
        return Ok(Some(norm));
    }
    Ok(None)
}

struct TriggerHit {
    timestamp_ns: u64,
    frame_idx: u32,
    severity: f64,
    similarity: f64,
    matched_kinds: Vec<String>,
    ttc_sec: Option<f64>,
    has_disengagement: bool,
    brake_g: Option<f64>,
    steering_torque_nm: Option<f64>,
    barge_in_latency_ms: Option<f64>,
    camera_refs: BTreeMap<String, String>,
}

struct WorkerAccumulator {
    clips: Vec<MinedScenarioClip>,
    episodes_scanned: usize,
    episodes_skipped_tenant: usize,
    episodes_matched: usize,
    frames_scanned: usize,
    frames_spatial_pruned: usize,
    frames_embedding_pruned: usize,
    raw_triggers_total: usize,
    episodes_with_disengagement: usize,
    trigger_counts_by_type: BTreeMap<String, usize>,
}

impl WorkerAccumulator {
    fn new() -> Self {
        Self {
            clips: Vec::new(),
            episodes_scanned: 0,
            episodes_skipped_tenant: 0,
            episodes_matched: 0,
            frames_scanned: 0,
            frames_spatial_pruned: 0,
            frames_embedding_pruned: 0,
            raw_triggers_total: 0,
            episodes_with_disengagement: 0,
            trigger_counts_by_type: BTreeMap::new(),
        }
    }
}

fn mine_episode_slice(
    episodes: &[ScenarioEpisode],
    query: &ScenarioQuery,
    query_emb_norm: Option<f64>,
) -> WorkerAccumulator {
    let mut acc = WorkerAccumulator::new();
    let pre_ns = query.pre_window_ms.saturating_mul(1_000_000);
    let post_ns = query.post_window_ms.saturating_mul(1_000_000);

    for ep in episodes {
        if let Some(ref req_tenant) = query.tenant_id
            && &ep.tenant_id != req_tenant
        {
            acc.episodes_skipped_tenant += 1;
            continue;
        }
        acc.episodes_scanned += 1;

        let mut hits: Vec<TriggerHit> = Vec::new();
        let mut ep_had_disengagement = false;

        for frame in &ep.frames {
            acc.frames_scanned += 1;
            if frame.human_disengagement {
                ep_had_disengagement = true;
            }

            // 1. Evaluate kinematic / CAN / voice trigger predicates
            let mut matched_kinds = Vec::new();
            let mut severity = 0.0f64;
            let mut all_ok = true;

            if query.predicates.is_empty() {
                // Allow pure spatial + embedding scenario mining
                severity = 1.0;
                matched_kinds.push("multimodal_match".into());
            } else {
                for pred in &query.predicates {
                    if let Some(sev) = pred.evaluate(frame) {
                        severity += sev;
                        matched_kinds.push(pred.kind_name());
                    } else {
                        all_ok = false;
                    }
                }
                let pred_passed = match query.match_mode {
                    PredicateMatchMode::Any => !matched_kinds.is_empty(),
                    PredicateMatchMode::All => all_ok && !matched_kinds.is_empty(),
                };
                if !pred_passed {
                    continue;
                }
            }

            // 2. O(1) 3D Spatial pruning on PC01 header (no point-cloud decompression!)
            if let Some(ref sp) = query.spatial
                && !sp.matches_frame(frame)
            {
                acc.frames_spatial_pruned += 1;
                continue;
            }

            // 3. Embedding cosine similarity constraint
            let similarity = if let (Some(emb_c), Some(norm_q)) = (&query.embedding, query_emb_norm)
            {
                let Some(ref fe) = frame.embedding else {
                    acc.frames_embedding_pruned += 1;
                    continue;
                };
                match cosine_similarity_with_norm(fe, &emb_c.query_embedding, norm_q) {
                    Some(sim) if sim >= emb_c.min_cosine_similarity => sim,
                    _ => {
                        acc.frames_embedding_pruned += 1;
                        continue;
                    }
                }
            } else {
                0.0
            };

            acc.raw_triggers_total += 1;
            for kind in &matched_kinds {
                *acc.trigger_counts_by_type.entry(kind.clone()).or_insert(0) += 1;
            }

            hits.push(TriggerHit {
                timestamp_ns: frame.timestamp_ns,
                frame_idx: frame.frame_index,
                severity,
                similarity,
                matched_kinds,
                ttc_sec: frame.ttc_sec,
                has_disengagement: frame.human_disengagement,
                brake_g: frame.brake_g,
                steering_torque_nm: frame.steering_torque_nm,
                barge_in_latency_ms: frame.voice_barge_in_latency_ms,
                camera_refs: frame.camera_refs.clone(),
            });
        }

        if ep_had_disengagement {
            acc.episodes_with_disengagement += 1;
        }
        if hits.is_empty() {
            continue;
        }
        acc.episodes_matched += 1;

        // Sort hits by timestamp to merge overlapping [t - pre_ns, t + post_ns] clip windows
        hits.sort_unstable_by_key(|h| (h.timestamp_ns, h.frame_idx));

        // Compute true min/max timestamp across all frames (handles unsorted frames cleanly)
        let mut ep_start = ep.start_time_ns;
        let mut ep_end = ep.end_time_ns;
        for f in &ep.frames {
            if f.timestamp_ns < ep_start {
                ep_start = f.timestamp_ns;
            }
            if f.timestamp_ns > ep_end {
                ep_end = f.timestamp_ns;
            }
        }
        if ep_start > ep_end {
            ep_end = ep_start;
        }

        struct OpenWindow {
            start_ns: u64,
            end_ns: u64,
            peak_trigger_ns: u64,
            peak_composite: f64,
            peak_severity: f64,
            max_similarity: f64,
            trigger_count: u32,
            kinds: BTreeSet<String>,
            min_ttc: Option<f64>,
            has_disengagement: bool,
            max_brake_g: Option<f64>,
            max_torque: Option<f64>,
            max_barge_in: Option<f64>,
            camera_refs: BTreeMap<String, String>,
        }

        let mut merged: Vec<OpenWindow> = Vec::new();
        for hit in hits {
            let w_start = hit
                .timestamp_ns
                .saturating_sub(pre_ns)
                .max(ep_start)
                .min(hit.timestamp_ns);
            let w_end = hit
                .timestamp_ns
                .saturating_add(post_ns)
                .min(ep_end.max(hit.timestamp_ns))
                .max(w_start);

            let finite_ttc = hit.ttc_sec.filter(|v| v.is_finite());
            let finite_brake = hit.brake_g.filter(|v| v.is_finite());
            let finite_torque = hit
                .steering_torque_nm
                .filter(|v| v.is_finite())
                .map(f64::abs);
            let finite_barge_in = hit.barge_in_latency_ms.filter(|v| v.is_finite());

            let hit_composite = hit.severity * (1.0 + 0.5 * hit.similarity.max(0.0));
            if let Some(last) = merged.last_mut()
                && w_start <= last.end_ns
            {
                if w_end > last.end_ns {
                    last.end_ns = w_end;
                }
                // The peak is the frame with the highest own score; the first one wins a tie.
                if hit_composite > last.peak_composite {
                    last.peak_composite = hit_composite;
                    last.peak_trigger_ns = hit.timestamp_ns;
                }
                last.peak_severity = last.peak_severity.max(hit.severity);
                if hit.similarity > last.max_similarity {
                    last.max_similarity = hit.similarity;
                }
                last.trigger_count += 1;
                for k in hit.matched_kinds {
                    last.kinds.insert(k);
                }
                if let Some(t) = finite_ttc {
                    last.min_ttc = Some(last.min_ttc.map_or(t, |cur| cur.min(t)));
                }
                last.has_disengagement |= hit.has_disengagement;
                if let Some(b) = finite_brake {
                    last.max_brake_g = Some(last.max_brake_g.map_or(b, |cur| cur.max(b)));
                }
                if let Some(a) = finite_torque {
                    last.max_torque = Some(last.max_torque.map_or(a, |cur| cur.max(a)));
                }
                if let Some(bi) = finite_barge_in {
                    last.max_barge_in = Some(last.max_barge_in.map_or(bi, |cur| cur.max(bi)));
                }
                for (ck, cv) in hit.camera_refs {
                    last.camera_refs.entry(ck).or_insert(cv);
                }
                continue;
            }

            let mut kinds = BTreeSet::new();
            for k in hit.matched_kinds {
                kinds.insert(k);
            }
            merged.push(OpenWindow {
                start_ns: w_start,
                end_ns: w_end,
                peak_trigger_ns: hit.timestamp_ns,
                peak_composite: hit_composite,
                peak_severity: hit.severity,
                max_similarity: hit.similarity,
                trigger_count: 1,
                kinds,
                min_ttc: finite_ttc,
                has_disengagement: hit.has_disengagement,
                max_brake_g: finite_brake,
                max_torque: finite_torque,
                max_barge_in: finite_barge_in,
                camera_refs: hit.camera_refs,
            });
        }

        // Map each merged time window to exact [start_frame_idx, end_frame_idx] in O(F log F + M log F)
        // using a sorted timestamp index + monotonic two-pointer / partition_point sweep!
        let mut sorted_frames: Vec<(u64, u32)> = ep
            .frames
            .iter()
            .map(|f| (f.timestamp_ns, f.frame_index))
            .collect();
        if !sorted_frames.windows(2).all(|w| w[0].0 <= w[1].0) {
            sorted_frames.sort_unstable_by_key(|&(ts, fi)| (ts, fi));
        }
        let mut cursor = 0usize;
        for (ci, win) in merged.into_iter().enumerate() {
            let rel = sorted_frames[cursor..].partition_point(|&(ts, _)| ts < win.start_ns);
            cursor += rel;
            let mut start_fi = u32::MAX;
            let mut end_fi = 0u32;
            let mut frame_count = 0u32;
            while cursor < sorted_frames.len() && sorted_frames[cursor].0 <= win.end_ns {
                let fi = sorted_frames[cursor].1;
                frame_count = frame_count.saturating_add(1);
                if fi < start_fi {
                    start_fi = fi;
                }
                if fi > end_fi {
                    end_fi = fi;
                }
                cursor += 1;
            }
            if start_fi == u32::MAX {
                start_fi = 0;
            }
            let sim_bonus = win.max_similarity.max(0.0);
            let composite = win.peak_severity * (1.0 + 0.5 * sim_bonus)
                + 0.1 * (win.trigger_count as f64).ln_1p();

            acc.clips.push(MinedScenarioClip {
                clip_id: format!("{}_clip_{:03}", ep.episode_id, ci),
                episode_id: ep.episode_id.clone(),
                tenant_id: ep.tenant_id.clone(),
                vehicle_or_robot_id: ep.vehicle_or_robot_id.clone(),
                task_instruction: ep.task_instruction.clone(),
                clip_start_ns: win.start_ns,
                clip_end_ns: win.end_ns,
                peak_trigger_ns: win.peak_trigger_ns,
                start_frame_idx: start_fi,
                end_frame_idx: end_fi,
                frame_count,
                trigger_count: win.trigger_count,
                severity_score: win.peak_severity,
                similarity_score: win.max_similarity,
                composite_score: composite,
                matched_triggers: win.kinds.into_iter().collect(),
                min_ttc_sec: win.min_ttc,
                has_disengagement: win.has_disengagement,
                max_brake_g: win.max_brake_g,
                max_steering_torque_nm: win.max_torque,
                max_barge_in_latency_ms: win.max_barge_in,
                camera_refs: win.camera_refs,
            });
        }
    }

    acc
}

/// Execute a multimodal `MINE SCENARIOS` query across `episodes` with deterministic parallel
/// execution, `O(1)` `PC01` spatial header pruning, clip-window merging, and composite ranking.
pub fn mine_scenarios(
    episodes: &[ScenarioEpisode],
    query: &ScenarioQuery,
) -> Result<ScenarioMiningReport> {
    let t0 = Instant::now();
    let query_emb_norm = validate_query(query)?;

    let desired_threads = query
        .num_threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        })
        .clamp(1, 32);

    let worker_results: Vec<WorkerAccumulator> =
        if desired_threads == 1 || episodes.len() < 32 {
            vec![mine_episode_slice(episodes, query, query_emb_norm)]
        } else {
            let chunk_size = episodes.len().div_ceil(desired_threads);
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for slice in episodes.chunks(chunk_size) {
                    handles.push(scope.spawn(move || {
                        mine_episode_slice(slice, query, query_emb_norm)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("scenario_mining worker thread panicked"))
                    .collect()
            })
        };

    let mut all_clips = Vec::new();
    let mut stats = FleetTriggerStats::default();
    let mut episodes_with_disengagement = 0usize;

    for w in worker_results {
        all_clips.extend(w.clips);
        stats.episodes_scanned += w.episodes_scanned;
        stats.episodes_skipped_tenant += w.episodes_skipped_tenant;
        stats.episodes_matched += w.episodes_matched;
        stats.frames_scanned += w.frames_scanned;
        stats.frames_spatial_pruned += w.frames_spatial_pruned;
        stats.frames_embedding_pruned += w.frames_embedding_pruned;
        stats.raw_triggers_total += w.raw_triggers_total;
        episodes_with_disengagement += w.episodes_with_disengagement;
        for (k, v) in w.trigger_counts_by_type {
            *stats.trigger_counts_by_type.entry(k).or_insert(0) += v;
        }
    }

    // Deterministic total ordering: composite_score DESC, then tenant_id ASC, episode_id ASC, clip_start_ns ASC
    all_clips.sort_by(|a, b| {
        b.composite_score
            .total_cmp(&a.composite_score)
            .then_with(|| a.tenant_id.cmp(&b.tenant_id))
            .then_with(|| a.episode_id.cmp(&b.episode_id))
            .then_with(|| a.clip_start_ns.cmp(&b.clip_start_ns))
    });

    stats.merged_clips_total = all_clips.len();
    stats.disengagement_rate_per_episode = if stats.episodes_scanned == 0 {
        0.0
    } else {
        (episodes_with_disengagement as f64) / (stats.episodes_scanned as f64)
    };
    stats.mean_composite_score = if all_clips.is_empty() {
        0.0
    } else {
        all_clips.iter().map(|c| c.composite_score).sum::<f64>() / (all_clips.len() as f64)
    };

    if let Some(cap) = query.max_clips {
        all_clips.truncate(cap);
    }
    stats.elapsed_us = t0.elapsed().as_micros() as u64;

    Ok(ScenarioMiningReport {
        clips: all_clips,
        stats,
    })
}

// ============================================================================
// 2. Direct Apache Arrow IPC Stream Exporter (Zero External Tools)
// ============================================================================

/// Export mined hard-scenario clips directly to a standard **Apache Arrow IPC Stream**
/// (`application/vnd.apache.arrow.stream`) ready for PyArrow, DuckDB, Ray, and PyTorch.
pub fn export_clips_arrow_ipc(report: &ScenarioMiningReport) -> Result<Vec<u8>> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("clip_id", DataType::Utf8, false),
        Field::new("episode_id", DataType::Utf8, false),
        Field::new("tenant_id", DataType::Utf8, false),
        Field::new("vehicle_or_robot_id", DataType::Utf8, false),
        Field::new("clip_start_ns", DataType::Int64, false),
        Field::new("clip_end_ns", DataType::Int64, false),
        Field::new("peak_trigger_ns", DataType::Int64, false),
        Field::new("duration_ms", DataType::Float64, false),
        Field::new("start_frame_idx", DataType::UInt32, false),
        Field::new("end_frame_idx", DataType::UInt32, false),
        Field::new("trigger_count", DataType::UInt32, false),
        Field::new("severity_score", DataType::Float64, false),
        Field::new("similarity_score", DataType::Float64, false),
        Field::new("composite_score", DataType::Float64, false),
        Field::new("matched_triggers", DataType::Utf8, false),
        Field::new("min_ttc_sec", DataType::Float64, true),
        Field::new("has_disengagement", DataType::Boolean, false),
        Field::new("max_brake_g", DataType::Float64, true),
        Field::new("max_barge_in_latency_ms", DataType::Float64, true),
        Field::new("frame_count", DataType::UInt32, false),
    ]));

    let n = report.clips.len();
    let mut clip_id = StringBuilder::with_capacity(n, n * 24);
    let mut episode_id = StringBuilder::with_capacity(n, n * 16);
    let mut tenant_id = StringBuilder::with_capacity(n, n * 12);
    let mut vehicle_id = StringBuilder::with_capacity(n, n * 16);
    let mut clip_start_ns = Int64Builder::with_capacity(n);
    let mut clip_end_ns = Int64Builder::with_capacity(n);
    let mut peak_trigger_ns = Int64Builder::with_capacity(n);
    let mut duration_ms = Float64Builder::with_capacity(n);
    let mut start_frame_idx = UInt32Builder::with_capacity(n);
    let mut end_frame_idx = UInt32Builder::with_capacity(n);
    let mut trigger_count = UInt32Builder::with_capacity(n);
    let mut frame_count = UInt32Builder::with_capacity(n);
    let mut severity_score = Float64Builder::with_capacity(n);
    let mut similarity_score = Float64Builder::with_capacity(n);
    let mut composite_score = Float64Builder::with_capacity(n);
    let mut matched_triggers = StringBuilder::with_capacity(n, n * 32);
    let mut min_ttc_sec = Float64Builder::with_capacity(n);
    let mut has_disengagement = BooleanBuilder::with_capacity(n);
    let mut max_brake_g = Float64Builder::with_capacity(n);
    let mut max_barge_in_latency_ms = Float64Builder::with_capacity(n);

    for c in &report.clips {
        clip_id.append_value(&c.clip_id);
        episode_id.append_value(&c.episode_id);
        tenant_id.append_value(&c.tenant_id);
        vehicle_id.append_value(&c.vehicle_or_robot_id);
        clip_start_ns.append_value(c.clip_start_ns as i64);
        clip_end_ns.append_value(c.clip_end_ns as i64);
        peak_trigger_ns.append_value(c.peak_trigger_ns as i64);
        duration_ms.append_value(c.duration_ms());
        start_frame_idx.append_value(c.start_frame_idx);
        end_frame_idx.append_value(c.end_frame_idx);
        trigger_count.append_value(c.trigger_count);
        frame_count.append_value(c.frame_count);
        severity_score.append_value(c.severity_score);
        similarity_score.append_value(c.similarity_score);
        composite_score.append_value(c.composite_score);
        matched_triggers.append_value(c.matched_triggers.join(","));
        match c.min_ttc_sec {
            Some(v) => min_ttc_sec.append_value(v),
            None => min_ttc_sec.append_null(),
        }
        has_disengagement.append_value(c.has_disengagement);
        match c.max_brake_g {
            Some(v) => max_brake_g.append_value(v),
            None => max_brake_g.append_null(),
        }
        match c.max_barge_in_latency_ms {
            Some(v) => max_barge_in_latency_ms.append_value(v),
            None => max_barge_in_latency_ms.append_null(),
        }
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(clip_id.finish()),
        Arc::new(episode_id.finish()),
        Arc::new(tenant_id.finish()),
        Arc::new(vehicle_id.finish()),
        Arc::new(clip_start_ns.finish()),
        Arc::new(clip_end_ns.finish()),
        Arc::new(peak_trigger_ns.finish()),
        Arc::new(duration_ms.finish()),
        Arc::new(start_frame_idx.finish()),
        Arc::new(end_frame_idx.finish()),
        Arc::new(trigger_count.finish()),
        Arc::new(severity_score.finish()),
        Arc::new(similarity_score.finish()),
        Arc::new(composite_score.finish()),
        Arc::new(matched_triggers.finish()),
        Arc::new(min_ttc_sec.finish()),
        Arc::new(has_disengagement.finish()),
        Arc::new(max_brake_g.finish()),
        Arc::new(max_barge_in_latency_ms.finish()),
        Arc::new(frame_count.finish()),
    ];

    let batch = RecordBatch::try_new(schema.clone(), columns)
        .map_err(|e| DbError::Storage(format!("Arrow RecordBatch build error: {e}")))?;

    let mut out = Vec::new();
    let mut writer = ArrowIpcStreamWriter::try_new(&mut out, &schema)
        .map_err(|e| DbError::Storage(format!("Arrow IPC StreamWriter init error: {e}")))?;
    writer
        .write(&batch)
        .map_err(|e| DbError::Storage(format!("Arrow IPC write error: {e}")))?;
    writer
        .finish()
        .map_err(|e| DbError::Storage(format!("Arrow IPC finish error: {e}")))?;
    Ok(out)
}

/// Read back an Arrow IPC Stream produced by [`export_clips_arrow_ipc`].
pub fn read_clips_arrow_ipc(bytes: &[u8]) -> Result<Vec<RecordBatch>> {
    let reader = ArrowIpcStreamReader::try_new(Cursor::new(bytes), None)
        .map_err(|e| DbError::Codec(format!("Arrow IPC StreamReader init error: {e}")))?;
    let mut batches = Vec::new();
    for res in reader {
        let b = res.map_err(|e| DbError::Codec(format!("Arrow IPC batch read error: {e}")))?;
        batches.push(b);
    }
    Ok(batches)
}

// ============================================================================
// 3. LeRobot v3 Episode Manifest Exporter
// ============================================================================

/// Export mined clips as a HuggingFace **LeRobot v3** dataset manifest (`info.json` + episode index).
pub fn export_lerobot_v3_manifest(
    report: &ScenarioMiningReport,
    dataset_name: &str,
    fps: u32,
) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("codebase_version".into(), JsonValue::String("v3.0".into()));
    root.insert(
        "dataset_name".into(),
        JsonValue::String(dataset_name.to_string()),
    );
    root.insert("fps".into(), JsonValue::Int(fps as i64));
    root.insert(
        "total_episodes".into(),
        JsonValue::Int(report.clips.len() as i64),
    );

    let mut total_frames = 0u64;
    let mut ep_entries = Vec::with_capacity(report.clips.len());
    for (idx, clip) in report.clips.iter().enumerate() {
        let len = u64::from(clip.frame_count);
        total_frames += len;

        let mut e = BTreeMap::new();
        e.insert("episode_index".into(), JsonValue::Int(idx as i64));
        e.insert("clip_id".into(), JsonValue::String(clip.clip_id.clone()));
        e.insert(
            "source_episode_id".into(),
            JsonValue::String(clip.episode_id.clone()),
        );
        e.insert("tenant_id".into(), JsonValue::String(clip.tenant_id.clone()));
        e.insert(
            "robot_type".into(),
            JsonValue::String(clip.vehicle_or_robot_id.clone()),
        );
        e.insert(
            "tasks".into(),
            JsonValue::Array(vec![JsonValue::String(clip.task_instruction.clone())]),
        );
        e.insert("length".into(), JsonValue::Int(len as i64));
        e.insert(
            "clip_start_ns".into(),
            JsonValue::Int(clip.clip_start_ns as i64),
        );
        e.insert(
            "clip_end_ns".into(),
            JsonValue::Int(clip.clip_end_ns as i64),
        );
        e.insert(
            "peak_trigger_ns".into(),
            JsonValue::Int(clip.peak_trigger_ns as i64),
        );
        e.insert(
            "composite_score".into(),
            JsonValue::Float(clip.composite_score),
        );
        e.insert(
            "triggers".into(),
            JsonValue::Array(
                clip.matched_triggers
                    .iter()
                    .map(|t| JsonValue::String(t.clone()))
                    .collect(),
            ),
        );
        e.insert(
            "data_path".into(),
            JsonValue::String(format!("data/chunk-000/episode_{idx:06}.parquet")),
        );
        let mut videos = BTreeMap::new();
        for (cam, uri) in &clip.camera_refs {
            videos.insert(cam.clone(), JsonValue::String(uri.clone()));
        }
        e.insert("video_paths".into(), JsonValue::Object(videos));
        ep_entries.push(JsonValue::Object(e));
    }

    root.insert("total_frames".into(), JsonValue::Int(total_frames as i64));
    root.insert("episodes".into(), JsonValue::Array(ep_entries));

    let mut stats_obj = BTreeMap::new();
    stats_obj.insert(
        "episodes_scanned".into(),
        JsonValue::Int(report.stats.episodes_scanned as i64),
    );
    stats_obj.insert(
        "frames_spatial_pruned".into(),
        JsonValue::Int(report.stats.frames_spatial_pruned as i64),
    );
    stats_obj.insert(
        "disengagement_rate_per_episode".into(),
        JsonValue::Float(report.stats.disengagement_rate_per_episode),
    );
    root.insert("mining_stats".into(), JsonValue::Object(stats_obj));
    JsonValue::Object(root)
}

// ============================================================================
// 4. Pure-Rust WebDataset POSIX ustar `.tar` Clip Shard Exporter
// ============================================================================

fn append_ustar_entry(tar: &mut Vec<u8>, name: &str, data: &[u8]) -> Result<()> {
    const MAX_USTAR_ENTRY_BYTES: u64 = 0o777_7777_7777;
    if name.len() > 99 || name.as_bytes().contains(&0) {
        return Err(DbError::InvalidArgument(format!(
            "WebDataset tar entry name '{name}' exceeds 99-byte POSIX ustar limit or contains NUL"
        )));
    }
    if (data.len() as u64) > MAX_USTAR_ENTRY_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "WebDataset tar entry '{name}' size {} exceeds POSIX ustar 8 GiB limit",
            data.len()
        )));
    }
    let mut hdr = [0u8; 512];
    hdr[0..name.len()].copy_from_slice(name.as_bytes());
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", data.len());
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    // Checksum field filled with spaces during checksum calculation
    hdr[148..156].fill(b' ');
    hdr[156] = b'0'; // regular file
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");

    let cksum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let ck_str = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(ck_str.as_bytes());

    tar.extend_from_slice(&hdr);
    tar.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        tar.resize(tar.len() + (512 - rem), 0);
    }
    Ok(())
}

/// Pack mined hard-scenario clips directly into a standard **WebDataset `.tar`** shard
/// (each sample writes `<idx>.json` metadata + `<idx>.frames.jsonl` synchronized clip frames).
pub fn export_webdataset_tar(
    report: &ScenarioMiningReport,
    episodes: &[ScenarioEpisode],
) -> Result<Vec<u8>> {
    // Key strictly by (tenant_id, episode_id) to prevent cross-tenant frame leakage on colliding episode_ids!
    let ep_map: BTreeMap<(&str, &str), &ScenarioEpisode> = episodes
        .iter()
        .map(|e| ((e.tenant_id.as_str(), e.episode_id.as_str()), e))
        .collect();
    // Lazily cached sorted (timestamp_ns, orig_frame_idx) indices eliminate O(M * F) scans
    let mut sorted_index_cache: BTreeMap<(&str, &str), Vec<(u64, usize)>> = BTreeMap::new();

    let mut tar = Vec::with_capacity(report.clips.len() * 2048 + 1024);
    for (idx, clip) in report.clips.iter().enumerate() {
        let meta_name = format!("sample_{idx:06}.json");
        let meta_bytes = clip.to_json().to_canonical_string().into_bytes();
        append_ustar_entry(&mut tar, &meta_name, &meta_bytes)?;

        let mut jsonl = String::new();
        let key = (clip.tenant_id.as_str(), clip.episode_id.as_str());
        if let Some(&ep) = ep_map.get(&key) {
            let sorted_idx = sorted_index_cache.entry(key).or_insert_with(|| {
                let mut v: Vec<(u64, usize)> = ep
                    .frames
                    .iter()
                    .enumerate()
                    .map(|(i, f)| (f.timestamp_ns, i))
                    .collect();
                if !v.windows(2).all(|w| w[0].0 <= w[1].0) {
                    v.sort_unstable_by_key(|&(ts, i)| (ts, i));
                }
                v
            });
            let start_pos = sorted_idx.partition_point(|&(ts, _)| ts < clip.clip_start_ns);
            for &(ts, orig_i) in &sorted_idx[start_pos..] {
                if ts > clip.clip_end_ns {
                    break;
                }
                let f = &ep.frames[orig_i];
                let mut fm = BTreeMap::new();
                fm.insert("frame_index".into(), JsonValue::Int(f.frame_index as i64));
                fm.insert("timestamp_ns".into(), JsonValue::Int(f.timestamp_ns as i64));
                fm.insert(
                    "human_disengagement".into(),
                    JsonValue::Bool(f.human_disengagement),
                );
                if let Some(v) = f.ttc_sec.filter(|v| v.is_finite()) {
                    fm.insert("ttc_sec".into(), JsonValue::Float(v));
                }
                if let Some(v) = f.brake_g.filter(|v| v.is_finite()) {
                    fm.insert("brake_g".into(), JsonValue::Float(v));
                }
                jsonl.push_str(&JsonValue::Object(fm).to_canonical_string());
                jsonl.push('\n');
            }
        }
        let frames_name = format!("sample_{idx:06}.frames.jsonl");
        append_ustar_entry(&mut tar, &frames_name, jsonl.as_bytes())?;
    }
    // POSIX tar EOF marker: two 512-byte zero blocks
    tar.resize(tar.len() + 1024, 0);
    Ok(tar)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::pointcloud::{LidarPoint, encode_lidar_lossless};

    #[test]
    fn test_scenario_mining_multimodal_and_exporters() {
        let cloud = vec![
            LidarPoint { x: 12.0, y: 1.0, z: 0.5, intensity: 100, ring: 0, timestamp_offset_us: 0 },
            LidarPoint { x: 15.0, y: 2.0, z: 1.2, intensity: 120, ring: 1, timestamp_offset_us: 10 },
        ];
        let pc01 = encode_lidar_lossless(&cloud).unwrap();
        let hdr = pointcloud::inspect_header(&pc01).unwrap();

        let ep = ScenarioEpisode {
            episode_id: "ep_cutin_001".into(),
            tenant_id: "fleet_av_us_west".into(),
            vehicle_or_robot_id: "av_veh_0042".into(),
            task_instruction: "highway merge unprotected".into(),
            start_time_ns: 1_000_000_000,
            end_time_ns: 15_000_000_000,
            frames: vec![
                ScenarioFrame {
                    frame_index: 0,
                    timestamp_ns: 5_000_000_000,
                    ttc_sec: Some(1.1),
                    human_disengagement: true,
                    brake_g: Some(0.72),
                    pointcloud_header: Some(hdr.clone()),
                    embedding: Some(vec![0.8, 0.6, 0.0]),
                    ..Default::default()
                },
                ScenarioFrame {
                    frame_index: 1,
                    timestamp_ns: 6_500_000_000,
                    ttc_sec: Some(0.9),
                    human_disengagement: false,
                    brake_g: Some(0.85),
                    pointcloud_header: Some(hdr),
                    embedding: Some(vec![0.82, 0.57, 0.0]),
                    ..Default::default()
                },
            ],
        };

        let query = ScenarioQuery {
            predicates: vec![
                ScenarioPredicate::TtcBelow(1.5),
                ScenarioPredicate::HumanDisengagement,
            ],
            match_mode: PredicateMatchMode::Any,
            spatial: Some(SpatialConstraint::WithinBbox {
                min_xyz: [10.0, 0.0, 0.0],
                max_xyz: [20.0, 5.0, 3.0],
            }),
            embedding: Some(EmbeddingConstraint {
                query_embedding: vec![0.8, 0.6, 0.0],
                min_cosine_similarity: 0.95,
            }),
            pre_window_ms: 5_000,
            post_window_ms: 5_000,
            tenant_id: Some("fleet_av_us_west".into()),
            max_clips: Some(10),
            num_threads: Some(2),
        };

        let report = mine_scenarios(std::slice::from_ref(&ep), &query).unwrap();
        assert_eq!(report.clips.len(), 1); // Overlapping +-5s windows merged into 1 clip!
        assert_eq!(report.clips[0].trigger_count, 2);
        assert!(report.clips[0].has_disengagement);

        // Verify Arrow IPC stream roundtrip
        let ipc = export_clips_arrow_ipc(&report).unwrap();
        let batches = read_clips_arrow_ipc(&ipc).unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].num_rows(), 1);

        // Verify LeRobot v3 manifest
        let lr = export_lerobot_v3_manifest(&report, "fleet_hard_cutins", 36);
        assert_eq!(lr.get("codebase_version").and_then(|v| v.as_str()), Some("v3.0"));
        assert_eq!(lr.get("total_episodes").and_then(|v| v.as_i64()), Some(1));

        // Verify WebDataset tar
        let tar = export_webdataset_tar(&report, &[ep]).unwrap();
        assert!(tar.len() >= 2048);
        assert_eq!(&tar[257..262], b"ustar");
    }
}
