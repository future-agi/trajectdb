//! 10-Years-Ahead Embodied AI, Robotics Kinematics/VLA Sensor Frames, and Hierarchical Plan Graphs.
//!
//! Aligns with LeRobot v2/v3, RLDS, and MCAP schemas while deduplicating multimodal camera/LiDAR/
//! tactile/audio blobs via TrajectDB's BLAKE3 Merkle-DAG chunk store.

use std::collections::BTreeMap;

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};

/// High-frequency physical/embodied/edge telemetry frame (kinematics, SE(3) pose, VLA action chunk, safety).
#[derive(Debug, Clone, PartialEq)]
pub struct SensorFrame {
    pub frame_id: String,
    pub embodiment_id: String,
    pub episode_id: String,
    pub trace_id: TraceId,
    pub step_index: u32,
    pub timestamp_ns: u64,
    pub control_hz: f32,
    /// Proprioceptive joint state vectors.
    pub joint_positions: Vec<f32>,
    pub joint_velocities: Vec<f32>,
    pub joint_torques: Vec<f32>,
    /// End-effector SE(3) pose: [x, y, z, qx, qy, qz, qw].
    pub ee_pose: [f64; 7],
    /// Predicted VLA / Diffusion Policy action horizon chunk.
    pub action_chunk: Vec<f32>,
    /// Content-addressed BLAKE3 hashes for RGB-D images, LiDAR point clouds, tactile arrays, audio.
    pub modal_blob_refs: BTreeMap<String, Hash256>,
    pub task_instruction: String,
    pub vla_latency_ms: f64,
    pub safety_interlock_triggered: bool,
    pub battery_pct: f32,
    pub thermal_c: f32,
    pub reward: Option<f64>,
    pub is_terminal: bool,
    pub attributes: BTreeMap<String, JsonValue>,
    /// Server-stamped row-level security metadata persisted outside `attributes`.
    pub rls_stamp: Option<BTreeMap<String, JsonValue>>,
}

#[inline]
fn f32_to_json(v: f32) -> JsonValue {
    if v.is_finite() {
        JsonValue::Float(v as f64)
    } else {
        JsonValue::Null
    }
}

#[inline]
fn f64_to_json(v: f64) -> JsonValue {
    if v.is_finite() {
        JsonValue::Float(v)
    } else {
        JsonValue::Null
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SensorFrameCodecMode {
    pub nan_positional: bool,
    pub optional_pose_hz: bool,
}

impl SensorFrameCodecMode {
    pub(crate) fn current() -> Self {
        Self {
            nan_positional: !crate::cluster::apply_level::replicated_apply_below(
                crate::cluster::apply_level::LEVEL_SENSOR_FRAME_NULL_ALIGNMENT,
            ),
            optional_pose_hz: !crate::cluster::apply_level::legacy_optional_sensor_frame_pose_hz_active(),
        }
    }
}

impl SensorFrame {
    /// Returns `Some(control_hz)` when a finite control rate was recorded, or `None` when absent.
    #[inline]
    pub fn control_hz_opt(&self) -> Option<f32> {
        self.control_hz.is_finite().then_some(self.control_hz)
    }

    /// Returns `true` when at least one `ee_pose` component is finite (not an absent sentinel).
    #[inline]
    pub fn has_ee_pose(&self) -> bool {
        self.ee_pose.iter().any(|v| v.is_finite())
    }

    pub fn lsm_key(&self) -> String {
        format!(
            "{}:{}:{:08}:{}",
            self.embodiment_id, self.episode_id, self.step_index, self.frame_id
        )
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("frame_id".into(), JsonValue::String(self.frame_id.clone()));
        m.insert("embodiment_id".into(), JsonValue::String(self.embodiment_id.clone()));
        m.insert("episode_id".into(), JsonValue::String(self.episode_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        m.insert("step_index".into(), JsonValue::Int(self.step_index as i64));
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns as i64));
        if let Some(hz) = self.control_hz_opt() {
            m.insert("control_hz".into(), JsonValue::Float(hz as f64));
        }
        m.insert(
            "joint_positions".into(),
            JsonValue::Array(self.joint_positions.iter().map(|&f| f32_to_json(f)).collect()),
        );
        m.insert(
            "joint_velocities".into(),
            JsonValue::Array(self.joint_velocities.iter().map(|&f| f32_to_json(f)).collect()),
        );
        m.insert(
            "joint_torques".into(),
            JsonValue::Array(self.joint_torques.iter().map(|&f| f32_to_json(f)).collect()),
        );
        if self.has_ee_pose() {
            m.insert(
                "ee_pose".into(),
                JsonValue::Array(self.ee_pose.iter().map(|&f| f64_to_json(f)).collect()),
            );
        }
        m.insert(
            "action_chunk".into(),
            JsonValue::Array(self.action_chunk.iter().map(|&f| f32_to_json(f)).collect()),
        );
        let blobs: BTreeMap<String, JsonValue> = self
            .modal_blob_refs
            .iter()
            .map(|(k, h)| (k.clone(), JsonValue::String(h.to_hex())))
            .collect();
        m.insert("modal_blob_refs".into(), JsonValue::Object(blobs));
        m.insert("task_instruction".into(), JsonValue::String(self.task_instruction.clone()));
        m.insert("vla_latency_ms".into(), JsonValue::Float(self.vla_latency_ms));
        m.insert(
            "safety_interlock_triggered".into(),
            JsonValue::Bool(self.safety_interlock_triggered),
        );
        m.insert("battery_pct".into(), JsonValue::Float(self.battery_pct as f64));
        m.insert("thermal_c".into(), JsonValue::Float(self.thermal_c as f64));
        if let Some(r) = self.reward {
            m.insert("reward".into(), JsonValue::Float(r));
        }
        m.insert("is_terminal".into(), JsonValue::Bool(self.is_terminal));
        if !self.attributes.is_empty() {
            m.insert("attributes".into(), JsonValue::Object(self.attributes.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Self::from_json_with_mode(v, SensorFrameCodecMode::current())
    }

    fn from_json_with_mode(v: &JsonValue, mode: SensorFrameCodecMode) -> Result<Self> {
        let strict_positional = mode.nan_positional;
        let optional_pose_hz = mode.optional_pose_hz;
        let now = now_unix_nanos();
        let trace_id = match v.get("trace_id").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => TraceId::parse_flexible(s)?,
            _ => TraceId::new_random(),
        };
        let parse_finite_f64 = |e: &JsonValue, label: &str| -> Result<f64> {
            match e {
                JsonValue::Null => Ok(f64::NAN),
                JsonValue::Float(f) if f.is_finite() => Ok(*f),
                JsonValue::Int(n) => Ok(*n as f64),
                JsonValue::String(s) => match s.parse::<f64>() {
                    Ok(f) if f.is_finite() => Ok(f),
                    _ => Err(DbError::InvalidArgument(format!(
                        "sensor frame '{label}' must be a number or null"
                    ))),
                },
                _ => Err(DbError::InvalidArgument(format!(
                    "sensor frame '{label}' must be a number or null"
                ))),
            }
        };
        let parse_f32_vec = |k: &str| -> Result<Vec<f32>> {
            if !strict_positional {
                return Ok(v
                    .get(k)
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|e| e.as_f64().map(|f| f as f32))
                            .collect()
                    })
                    .unwrap_or_default());
            }
            match v.get(k) {
                None | Some(JsonValue::Null) => Ok(Vec::new()),
                Some(JsonValue::Array(arr)) => {
                    let mut out = Vec::with_capacity(arr.len());
                    for (i, e) in arr.iter().enumerate() {
                        let label = format!("{k}[{i}]");
                        let val = parse_finite_f64(e, &label)?;
                        if val.is_nan() {
                            out.push(f32::NAN);
                        } else {
                            let fv = val as f32;
                            if !fv.is_finite() {
                                return Err(DbError::InvalidArgument(format!(
                                    "sensor frame '{label}' must be a number or null"
                                )));
                            }
                            out.push(fv);
                        }
                    }
                    Ok(out)
                }
                Some(_) => Err(DbError::InvalidArgument(format!(
                    "sensor frame '{k}' must be an array of numbers or null"
                ))),
            }
        };
        let mut ee_pose = if optional_pose_hz {
            [f64::NAN; 7]
        } else {
            [0.0f64; 7]
        };
        if !strict_positional {
            if let Some(arr) = v.get("ee_pose").and_then(|x| x.as_array()) {
                for (i, e) in arr.iter().take(7).enumerate() {
                    ee_pose[i] = e.as_f64().unwrap_or(0.0);
                }
            }
        } else {
            match v.get("ee_pose") {
                None | Some(JsonValue::Null) => {}
                Some(JsonValue::Array(arr)) => {
                    if optional_pose_hz {
                        if arr.len() != 7 {
                            return Err(DbError::InvalidArgument(format!(
                                "sensor frame 'ee_pose' expected 7 elements [x,y,z,qx,qy,qz,qw], got {}",
                                arr.len()
                            )));
                        }
                    } else if arr.len() > 7 {
                        return Err(DbError::InvalidArgument(format!(
                            "sensor frame 'ee_pose' expected at most 7 elements, got {}",
                            arr.len()
                        )));
                    }
                    for (i, e) in arr.iter().enumerate() {
                        let label = format!("ee_pose[{i}]");
                        ee_pose[i] = parse_finite_f64(e, &label)?;
                    }
                }
                Some(_) => {
                    return Err(DbError::InvalidArgument(
                        "sensor frame 'ee_pose' must be an array of numbers or null".into(),
                    ));
                }
            }
        }
        let control_hz = if optional_pose_hz {
            match v.get("control_hz") {
                None | Some(JsonValue::Null) => f32::NAN,
                Some(JsonValue::Float(f)) if f.is_finite() => {
                    let fv = *f as f32;
                    if !fv.is_finite() {
                        return Err(DbError::InvalidArgument(
                            "sensor frame 'control_hz' must be a finite number or null".into(),
                        ));
                    }
                    fv
                }
                Some(JsonValue::Int(n)) => {
                    let fv = *n as f32;
                    if !fv.is_finite() {
                        return Err(DbError::InvalidArgument(
                            "sensor frame 'control_hz' must be a finite number or null".into(),
                        ));
                    }
                    fv
                }
                Some(_) => {
                    return Err(DbError::InvalidArgument(
                        "sensor frame 'control_hz' must be a finite number or null".into(),
                    ));
                }
            }
        } else {
            v.get("control_hz").and_then(|x| x.as_f64()).unwrap_or(50.0) as f32
        };
        let mut modal_blob_refs = BTreeMap::new();
        if let Some(obj) = v.get("modal_blob_refs").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(hs) = val.as_str()
                    && let Ok(h) = Hash256::from_hex(hs) {
                        modal_blob_refs.insert(k.clone(), h);
                    }
            }
        }
        Ok(Self {
            frame_id: v
                .get("frame_id")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("frm_{}", SpanId::new_random().to_hex())),
            embodiment_id: v.get("embodiment_id").and_then(|x| x.as_str()).unwrap_or("robot_0").to_string(),
            episode_id: v.get("episode_id").and_then(|x| x.as_str()).unwrap_or("ep_0").to_string(),
            trace_id,
            step_index: v.get("step_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            timestamp_ns: v.get("timestamp_ns").and_then(|x| x.as_u64()).unwrap_or(now),
            control_hz,
            joint_positions: parse_f32_vec("joint_positions")?,
            joint_velocities: parse_f32_vec("joint_velocities")?,
            joint_torques: parse_f32_vec("joint_torques")?,
            ee_pose,
            action_chunk: parse_f32_vec("action_chunk")?,
            modal_blob_refs,
            task_instruction: v.get("task_instruction").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            vla_latency_ms: v.get("vla_latency_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            safety_interlock_triggered: v
                .get("safety_interlock_triggered")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            battery_pct: v.get("battery_pct").and_then(|x| x.as_f64()).unwrap_or(100.0) as f32,
            thermal_c: v.get("thermal_c").and_then(|x| x.as_f64()).unwrap_or(35.0) as f32,
            reward: v.get("reward").and_then(|x| x.as_f64()),
            is_terminal: v.get("is_terminal").and_then(|x| x.as_bool()).unwrap_or(false),
            attributes: v
                .get("attributes")
                .and_then(|x| x.as_object())
                .cloned()
                .unwrap_or_default(),
            rls_stamp: None,
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.encode_bin_with_marker(SensorFrameCodecMode::current())
    }

    /// Encode this frame for WAL/EvalLSM storage, attaching `"nan_positional": true` at level >= 2
    /// and `"optional_pose_hz": true` at level >= 3. Pre-upgrade and lower-level records without
    /// those markers decode under their original semantics across WAL replay and reopen.
    pub(crate) fn encode_bin_with_marker(&self, mode: SensorFrameCodecMode) -> Vec<u8> {
        let mut v = self.to_json();
        if let JsonValue::Object(ref mut m) = v {
            if mode.nan_positional {
                m.insert("nan_positional".into(), JsonValue::Bool(true));
                if !mode.optional_pose_hz && !self.has_ee_pose() {
                    m.insert("ee_pose".into(), JsonValue::Array(vec![JsonValue::Null; 7]));
                }
            }
            if mode.optional_pose_hz {
                m.insert("optional_pose_hz".into(), JsonValue::Bool(true));
            }
            if let Some(ref stamp) = self.rls_stamp
                && !stamp.is_empty()
            {
                m.insert(
                    crate::model::ids::ATTR_LINKED_RLS_STAMP.into(),
                    JsonValue::Object(stamp.clone()),
                );
            }
        }
        v.to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        Self::decode_bin_with_marker(data).map(|(frame, _)| frame)
    }

    pub(crate) fn decode_bin_with_marker(data: &[u8]) -> Result<(Self, SensorFrameCodecMode)> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        let v = json::parse(s)?;
        let mode = SensorFrameCodecMode {
            nan_positional: v
                .get("nan_positional")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            optional_pose_hz: v
                .get("optional_pose_hz")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
        };
        let mut frame = Self::from_json_with_mode(&v, mode)?;
        frame.rls_stamp = v
            .get(crate::model::ids::ATTR_LINKED_RLS_STAMP)
            .and_then(|x| x.as_object())
            .filter(|m| !m.is_empty())
            .cloned();
        Ok((frame, mode))
    }
}

/// Hierarchical Agent Plan & World-Model Prediction Graph.
#[derive(Debug, Clone, PartialEq)]
pub struct PlanStep {
    pub node_id: String,
    pub parent_id: Option<String>,
    pub description: String,
    pub status: String, // "PENDING", "RUNNING", "DONE", "FAILED", "REPLANNED"
    pub predicted_outcome: String,
    pub actual_outcome: String,
    pub prediction_error: f64,
}

impl PlanStep {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("node_id".into(), JsonValue::String(self.node_id.clone()));
        if let Some(p) = &self.parent_id {
            m.insert("parent_id".into(), JsonValue::String(p.clone()));
        }
        m.insert("description".into(), JsonValue::String(self.description.clone()));
        m.insert("status".into(), JsonValue::String(self.status.clone()));
        m.insert("predicted_outcome".into(), JsonValue::String(self.predicted_outcome.clone()));
        m.insert("actual_outcome".into(), JsonValue::String(self.actual_outcome.clone()));
        m.insert("prediction_error".into(), JsonValue::Float(self.prediction_error));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        Some(Self {
            node_id: v.get("node_id")?.as_str()?.to_string(),
            parent_id: v.get("parent_id").and_then(|x| x.as_str()).map(|s| s.to_string()),
            description: v.get("description").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            status: v.get("status").and_then(|x| x.as_str()).unwrap_or("PENDING").to_string(),
            predicted_outcome: v.get("predicted_outcome").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            actual_outcome: v.get("actual_outcome").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            prediction_error: v.get("prediction_error").and_then(|x| x.as_f64()).unwrap_or(0.0),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlanGraph {
    pub plan_id: String,
    pub trace_id: TraceId,
    pub agent_name: String,
    pub version: u32,
    pub goal: String,
    pub steps: Vec<PlanStep>,
    pub created_ns: u64,
    /// Server-stamped row-level security metadata persisted outside public JSON.
    pub rls_stamp: Option<BTreeMap<String, JsonValue>>,
}

impl PlanGraph {
    pub fn lsm_key(&self) -> String {
        format!("{}:{}:v{:04}", self.trace_id.to_hex(), self.plan_id, self.version)
    }

    pub fn mean_prediction_error(&self) -> f64 {
        if self.steps.is_empty() {
            return 0.0;
        }
        self.steps.iter().map(|s| s.prediction_error).sum::<f64>() / self.steps.len() as f64
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("plan_id".into(), JsonValue::String(self.plan_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        m.insert("agent_name".into(), JsonValue::String(self.agent_name.clone()));
        m.insert("version".into(), JsonValue::Int(self.version as i64));
        m.insert("goal".into(), JsonValue::String(self.goal.clone()));
        m.insert("mean_prediction_error".into(), JsonValue::Float(self.mean_prediction_error()));
        m.insert(
            "steps".into(),
            JsonValue::Array(self.steps.iter().map(|s| s.to_json()).collect()),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let trace_id = match v.get("trace_id").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => TraceId::parse_flexible(s)?,
            _ => TraceId::new_random(),
        };
        Ok(Self {
            plan_id: v
                .get("plan_id")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("plan_{}", SpanId::new_random().to_hex())),
            trace_id,
            agent_name: v.get("agent_name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            version: v.get("version").and_then(|x| x.as_u64()).unwrap_or(1) as u32,
            goal: v.get("goal").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            steps: v
                .get("steps")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(PlanStep::from_json).collect())
                .unwrap_or_default(),
            created_ns: v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or_else(now_unix_nanos),
            rls_stamp: None,
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        let mut v = self.to_json();
        if let (Some(stamp), JsonValue::Object(m)) = (&self.rls_stamp, &mut v)
            && !stamp.is_empty()
        {
            m.insert(
                crate::model::ids::ATTR_LINKED_RLS_STAMP.into(),
                JsonValue::Object(stamp.clone()),
            );
        }
        v.to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        let v = json::parse(s)?;
        let mut rec = Self::from_json(&v)?;
        rec.rls_stamp = v
            .get(crate::model::ids::ATTR_LINKED_RLS_STAMP)
            .and_then(|x| x.as_object())
            .filter(|m| !m.is_empty())
            .cloned();
        Ok(rec)
    }
}

/// Export an episode of robotics `SensorFrame`s into LeRobot/RLDS-compatible JSON episode bundle.
pub fn export_lerobot_episode(episode_id: &str, frames: &[SensorFrame]) -> JsonValue {
    let mut sorted = frames.to_vec();
    sorted.sort_by_key(|f| (f.step_index, f.timestamp_ns));
    let mut m = BTreeMap::new();
    m.insert("format".into(), JsonValue::String("lerobot_rlds_v3".into()));
    m.insert("episode_id".into(), JsonValue::String(episode_id.into()));
    m.insert("length".into(), JsonValue::Int(sorted.len() as i64));
    if let Some(first) = sorted.first() {
        m.insert("embodiment_id".into(), JsonValue::String(first.embodiment_id.clone()));
        if let Some(hz) = sorted.iter().find_map(SensorFrame::control_hz_opt) {
            m.insert("fps".into(), JsonValue::Float(hz as f64));
        }
        m.insert("task".into(), JsonValue::String(first.task_instruction.clone()));
    }
    let steps: Vec<JsonValue> = sorted
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let mut sm = BTreeMap::new();
            sm.insert("step_index".into(), JsonValue::Int(f.step_index as i64));
            sm.insert("timestamp_ns".into(), JsonValue::Int(f.timestamp_ns as i64));
            sm.insert("is_first".into(), JsonValue::Bool(i == 0));
            sm.insert("is_last".into(), JsonValue::Bool(i + 1 == sorted.len()));
            sm.insert("is_terminal".into(), JsonValue::Bool(f.is_terminal));
            sm.insert(
                "observation.state".into(),
                JsonValue::Array(f.joint_positions.iter().map(|&x| f32_to_json(x)).collect()),
            );
            if f.has_ee_pose() {
                sm.insert(
                    "observation.ee_pose".into(),
                    JsonValue::Array(f.ee_pose.iter().map(|&x| f64_to_json(x)).collect()),
                );
            }
            sm.insert(
                "action".into(),
                JsonValue::Array(f.action_chunk.iter().map(|&x| f32_to_json(x)).collect()),
            );
            if let Some(r) = f.reward {
                sm.insert("reward".into(), JsonValue::Float(r));
            }
            let blobs: BTreeMap<String, JsonValue> = f
                .modal_blob_refs
                .iter()
                .map(|(k, h)| (k.clone(), JsonValue::String(h.to_hex())))
                .collect();
            sm.insert("observation.modal_blobs".into(), JsonValue::Object(blobs));
            JsonValue::Object(sm)
        })
        .collect();
    m.insert("steps".into(), JsonValue::Array(steps));
    JsonValue::Object(m)
}
