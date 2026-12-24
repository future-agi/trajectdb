//! First-Class Multimodal Media (Audio, Video, Screenshots, DOM Snapshots, Point Clouds),
//! Continuous Chunked Media Streams (PCM16 DSP/Delta-DTX Audio & XOR Keyframe-Delta Video),
//! Real-Time Voice Telemetry (Waterfall Latency, Barge-In, Word Timestamps, QoS Diagnostics),
//! and Computer-Use / GUI Telemetry linked directly to Spans, Traces, and BLAKE3 Chunk Storage.

pub mod stream;
pub mod voice;

pub use stream::{
    analyze_pcm16, compute_dhash64, decode_frame_xor_lz4, decode_pcm16_delta_dtx,
    dhash_hamming_distance, encode_frame_xor_lz4, encode_pcm16_delta_dtx, encode_wav_pcm16,
    media_chunk_ref_decode_count, ChunkEncoding, MediaChunkRef, MediaTrack, PcmAnalysis,
};
pub use voice::{
    analyze_voice_session, VoiceDiagnosticsReport, VoicePipelineArch, VoiceSession, VoiceSpeaker,
    VoiceTurn, WordTimestamp,
};

pub(crate) use stream::analyze_pcm16_with_peak;

use std::collections::BTreeMap;

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::memory::MemoryRecord;
use crate::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use crate::model::span::Span;
use crate::robotics::SensorFrame;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MediaModality {
    Screenshot = 0,
    VideoFrame = 1,
    VideoClip = 2,
    AudioChunk = 3,
    DomSnapshot = 4,
    FileArtifact = 5,
    PointCloud = 6,
}

impl MediaModality {
    pub fn as_str(&self) -> &'static str {
        match self {
            MediaModality::Screenshot => "SCREENSHOT",
            MediaModality::VideoFrame => "VIDEO_FRAME",
            MediaModality::VideoClip => "VIDEO_CLIP",
            MediaModality::AudioChunk => "AUDIO_CHUNK",
            MediaModality::DomSnapshot => "DOM_SNAPSHOT",
            MediaModality::FileArtifact => "FILE_ARTIFACT",
            MediaModality::PointCloud => "POINT_CLOUD",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "SCREENSHOT" | "IMAGE" | "IMG" => MediaModality::Screenshot,
            "VIDEO_FRAME" | "FRAME" => MediaModality::VideoFrame,
            "VIDEO_CLIP" | "VIDEO" => MediaModality::VideoClip,
            "AUDIO_CHUNK" | "AUDIO" | "VOICE" => MediaModality::AudioChunk,
            "DOM_SNAPSHOT" | "DOM" | "HTML" => MediaModality::DomSnapshot,
            "POINT_CLOUD" | "LIDAR" => MediaModality::PointCloud,
            _ => MediaModality::FileArtifact,
        }
    }
}

/// Content-addressed multimodal asset whose raw binary payload lives in TrajectDB's
/// BLAKE3-deduplicated LZ4 chunk store (`blob_hash`).
#[derive(Debug, Clone, PartialEq)]
pub struct MediaAsset {
    pub asset_id: String,
    pub trace_id: TraceId,
    pub span_id: Option<SpanId>,
    pub user_id: String,
    pub step_index: u32,
    pub timestamp_ns: u64,
    pub modality: MediaModality,
    pub mime_type: String,
    /// BLAKE3-256 content address inside `MerkleDagStore`.
    pub blob_hash: Hash256,
    pub byte_len: u64,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    pub sample_rate_hz: Option<u32>,
    pub fps: Option<f32>,
    pub codec: String,
    /// Spoken audio transcript / OCR text / accessibility caption (auto-indexed in BM25 + HNSW!).
    pub transcript: String,
    pub caption: String,
    pub storage_tier: String,
    pub attributes: BTreeMap<String, JsonValue>,
    /// Server-stamped row-level security metadata persisted outside `attributes`.
    pub rls_stamp: Option<BTreeMap<String, JsonValue>>,
}

impl MediaAsset {
    pub fn lsm_key(&self) -> String {
        format!(
            "{}:{:08}:{}",
            self.trace_id.to_hex(),
            self.step_index,
            self.asset_id
        )
    }

    pub fn searchable_text(&self) -> String {
        let mut parts = vec![
            self.modality.as_str().to_string(),
            self.mime_type.clone(),
            self.codec.clone(),
        ];
        if !self.transcript.is_empty() {
            parts.push(self.transcript.clone());
        }
        if !self.caption.is_empty() {
            parts.push(self.caption.clone());
        }
        parts.join(" ")
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("asset_id".into(), JsonValue::String(self.asset_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        if let Some(s) = self.span_id {
            m.insert("span_id".into(), JsonValue::String(s.to_hex()));
        }
        m.insert("user_id".into(), JsonValue::String(self.user_id.clone()));
        m.insert("step_index".into(), JsonValue::Int(self.step_index as i64));
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns as i64));
        m.insert(
            "modality".into(),
            JsonValue::String(self.modality.as_str().into()),
        );
        m.insert("mime_type".into(), JsonValue::String(self.mime_type.clone()));
        m.insert("blob_hash".into(), JsonValue::String(self.blob_hash.to_hex()));
        m.insert("byte_len".into(), JsonValue::Int(self.byte_len as i64));
        if let Some(w) = self.width {
            m.insert("width".into(), JsonValue::Int(w as i64));
        }
        if let Some(h) = self.height {
            m.insert("height".into(), JsonValue::Int(h as i64));
        }
        if let Some(d) = self.duration_ms {
            m.insert("duration_ms".into(), JsonValue::Int(d as i64));
        }
        if let Some(sr) = self.sample_rate_hz {
            m.insert("sample_rate_hz".into(), JsonValue::Int(sr as i64));
        }
        if let Some(fps) = self.fps {
            m.insert("fps".into(), JsonValue::Float(fps as f64));
        }
        m.insert("codec".into(), JsonValue::String(self.codec.clone()));
        m.insert("transcript".into(), JsonValue::String(self.transcript.clone()));
        m.insert("caption".into(), JsonValue::String(self.caption.clone()));
        m.insert(
            "storage_tier".into(),
            JsonValue::String(self.storage_tier.clone()),
        );
        if !self.attributes.is_empty() {
            m.insert(
                "attributes".into(),
                JsonValue::Object(self.attributes.clone()),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let now = now_unix_nanos();
        let trace_id = match v.get("trace_id").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => TraceId::parse_flexible(s)?,
            _ => TraceId::new_random(),
        };
        let span_id = v
            .get("span_id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .and_then(|s| SpanId::parse_flexible(s).ok());
        let blob_hash = match v.get("blob_hash").and_then(|x| x.as_str()) {
            Some(h) if !h.is_empty() => Hash256::from_hex(h)?,
            _ => Hash256::ZERO,
        };
        let attributes = match v.get("attributes") {
            Some(JsonValue::Object(m)) => m.clone(),
            _ => BTreeMap::new(),
        };
        Ok(Self {
            asset_id: v
                .get("asset_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("media_{}", SpanId::new_random().to_hex())),
            trace_id,
            span_id,
            user_id: v
                .get("user_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            step_index: v.get("step_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            timestamp_ns: v.get("timestamp_ns").and_then(|x| x.as_u64()).unwrap_or(now),
            modality: MediaModality::from_str_loose(
                v.get("modality")
                    .and_then(|x| x.as_str())
                    .unwrap_or("SCREENSHOT"),
            ),
            mime_type: v
                .get("mime_type")
                .and_then(|x| x.as_str())
                .unwrap_or("application/octet-stream")
                .to_string(),
            blob_hash,
            byte_len: v.get("byte_len").and_then(|x| x.as_u64()).unwrap_or(0),
            width: v.get("width").and_then(|x| x.as_u64()).map(|n| n as u32),
            height: v.get("height").and_then(|x| x.as_u64()).map(|n| n as u32),
            duration_ms: v.get("duration_ms").and_then(|x| x.as_u64()),
            sample_rate_hz: v
                .get("sample_rate_hz")
                .and_then(|x| x.as_u64())
                .map(|n| n as u32),
            fps: v.get("fps").and_then(|x| x.as_f64()).map(|f| f as f32),
            codec: v
                .get("codec")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            transcript: v
                .get("transcript")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            caption: v
                .get("caption")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            storage_tier: v
                .get("storage_tier")
                .and_then(|x| x.as_str())
                .unwrap_or("HOT")
                .to_string(),
            attributes,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ComputerActionType {
    Click = 0,
    DoubleClick = 1,
    RightClick = 2,
    Drag = 3,
    TypeText = 4,
    KeyPress = 5,
    Scroll = 6,
    Hover = 7,
    Navigate = 8,
    AppSwitch = 9,
    TouchTap = 10,
    Swipe = 11,
    Screenshot = 12,
    AudioSpeak = 13,
    AudioListen = 14,
}

impl ComputerActionType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ComputerActionType::Click => "CLICK",
            ComputerActionType::DoubleClick => "DOUBLE_CLICK",
            ComputerActionType::RightClick => "RIGHT_CLICK",
            ComputerActionType::Drag => "DRAG",
            ComputerActionType::TypeText => "TYPE_TEXT",
            ComputerActionType::KeyPress => "KEY_PRESS",
            ComputerActionType::Scroll => "SCROLL",
            ComputerActionType::Hover => "HOVER",
            ComputerActionType::Navigate => "NAVIGATE",
            ComputerActionType::AppSwitch => "APP_SWITCH",
            ComputerActionType::TouchTap => "TOUCH_TAP",
            ComputerActionType::Swipe => "SWIPE",
            ComputerActionType::Screenshot => "SCREENSHOT",
            ComputerActionType::AudioSpeak => "AUDIO_SPEAK",
            ComputerActionType::AudioListen => "AUDIO_LISTEN",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "CLICK" | "LEFT_CLICK" => ComputerActionType::Click,
            "DOUBLE_CLICK" | "DBLCLICK" => ComputerActionType::DoubleClick,
            "RIGHT_CLICK" => ComputerActionType::RightClick,
            "DRAG" => ComputerActionType::Drag,
            "TYPE_TEXT" | "TYPE" | "INPUT" => ComputerActionType::TypeText,
            "KEY_PRESS" | "KEY" | "HOTKEY" => ComputerActionType::KeyPress,
            "SCROLL" => ComputerActionType::Scroll,
            "HOVER" | "MOUSE_MOVE" => ComputerActionType::Hover,
            "NAVIGATE" | "GOTO" => ComputerActionType::Navigate,
            "APP_SWITCH" | "FOCUS_APP" => ComputerActionType::AppSwitch,
            "TOUCH_TAP" | "TAP" => ComputerActionType::TouchTap,
            "SWIPE" => ComputerActionType::Swipe,
            "SCREENSHOT" => ComputerActionType::Screenshot,
            "AUDIO_SPEAK" | "SPEAK" => ComputerActionType::AudioSpeak,
            "AUDIO_LISTEN" | "LISTEN" => ComputerActionType::AudioListen,
            _ => ComputerActionType::Click,
        }
    }
}

/// Computer-use / GUI / Mobile / Voice agent interaction linked to before/after screenshots,
/// video frames, audio clips, DOM selectors, and the enclosing trace/span.
#[derive(Debug, Clone, PartialEq)]
pub struct ComputerAction {
    pub action_id: String,
    pub trace_id: TraceId,
    pub span_id: Option<SpanId>,
    pub user_id: String,
    pub step_index: u32,
    pub timestamp_ns: u64,
    pub action_type: ComputerActionType,
    pub x: Option<i32>,
    pub y: Option<i32>,
    pub end_x: Option<i32>,
    pub end_y: Option<i32>,
    pub button: String,
    pub text_input: String,
    pub key_combo: String,
    pub scroll_dx: i32,
    pub scroll_dy: i32,
    pub target_selector: String,
    pub app_name: String,
    pub window_title: String,
    pub url: String,
    pub viewport_w: Option<u32>,
    pub viewport_h: Option<u32>,
    /// Linked `MediaAsset.asset_id` captured immediately before/after the GUI action.
    pub before_media_id: Option<String>,
    pub after_media_id: Option<String>,
    /// Linked `MediaAsset.asset_id` for accompanying voice/audio input or speech output.
    pub audio_media_id: Option<String>,
    pub latency_ms: f64,
    pub succeeded: bool,
    pub attributes: BTreeMap<String, JsonValue>,
    /// Server-stamped row-level security metadata persisted outside `attributes`.
    pub rls_stamp: Option<BTreeMap<String, JsonValue>>,
}

impl ComputerAction {
    pub fn lsm_key(&self) -> String {
        format!(
            "{}:{:08}:{}",
            self.trace_id.to_hex(),
            self.step_index,
            self.action_id
        )
    }

    pub fn searchable_text(&self) -> String {
        let mut parts = vec![self.action_type.as_str().to_string()];
        for s in [
            &self.app_name,
            &self.window_title,
            &self.url,
            &self.target_selector,
            &self.text_input,
            &self.key_combo,
        ] {
            if !s.is_empty() {
                parts.push(s.clone());
            }
        }
        parts.join(" ")
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("action_id".into(), JsonValue::String(self.action_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        if let Some(s) = self.span_id {
            m.insert("span_id".into(), JsonValue::String(s.to_hex()));
        }
        m.insert("user_id".into(), JsonValue::String(self.user_id.clone()));
        m.insert("step_index".into(), JsonValue::Int(self.step_index as i64));
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns as i64));
        m.insert(
            "action_type".into(),
            JsonValue::String(self.action_type.as_str().into()),
        );
        if let Some(v) = self.x {
            m.insert("x".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.y {
            m.insert("y".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.end_x {
            m.insert("end_x".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.end_y {
            m.insert("end_y".into(), JsonValue::Int(v as i64));
        }
        m.insert("button".into(), JsonValue::String(self.button.clone()));
        m.insert("text_input".into(), JsonValue::String(self.text_input.clone()));
        m.insert("key_combo".into(), JsonValue::String(self.key_combo.clone()));
        m.insert("scroll_dx".into(), JsonValue::Int(self.scroll_dx as i64));
        m.insert("scroll_dy".into(), JsonValue::Int(self.scroll_dy as i64));
        m.insert(
            "target_selector".into(),
            JsonValue::String(self.target_selector.clone()),
        );
        m.insert("app_name".into(), JsonValue::String(self.app_name.clone()));
        m.insert(
            "window_title".into(),
            JsonValue::String(self.window_title.clone()),
        );
        m.insert("url".into(), JsonValue::String(self.url.clone()));
        if let Some(w) = self.viewport_w {
            m.insert("viewport_w".into(), JsonValue::Int(w as i64));
        }
        if let Some(h) = self.viewport_h {
            m.insert("viewport_h".into(), JsonValue::Int(h as i64));
        }
        if let Some(ref b) = self.before_media_id {
            m.insert("before_media_id".into(), JsonValue::String(b.clone()));
        }
        if let Some(ref a) = self.after_media_id {
            m.insert("after_media_id".into(), JsonValue::String(a.clone()));
        }
        if let Some(ref au) = self.audio_media_id {
            m.insert("audio_media_id".into(), JsonValue::String(au.clone()));
        }
        m.insert("latency_ms".into(), JsonValue::Float(self.latency_ms));
        m.insert("succeeded".into(), JsonValue::Bool(self.succeeded));
        if !self.attributes.is_empty() {
            m.insert(
                "attributes".into(),
                JsonValue::Object(self.attributes.clone()),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let now = now_unix_nanos();
        let trace_id = match v.get("trace_id").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => TraceId::parse_flexible(s)?,
            _ => TraceId::new_random(),
        };
        let span_id = v
            .get("span_id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .and_then(|s| SpanId::parse_flexible(s).ok());
        let attributes = match v.get("attributes") {
            Some(JsonValue::Object(m)) => m.clone(),
            _ => BTreeMap::new(),
        };
        Ok(Self {
            action_id: v
                .get("action_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("act_{}", SpanId::new_random().to_hex())),
            trace_id,
            span_id,
            user_id: v
                .get("user_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            step_index: v.get("step_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            timestamp_ns: v.get("timestamp_ns").and_then(|x| x.as_u64()).unwrap_or(now),
            action_type: ComputerActionType::from_str_loose(
                v.get("action_type")
                    .and_then(|x| x.as_str())
                    .unwrap_or("CLICK"),
            ),
            x: v.get("x").and_then(|x| x.as_i64()).map(|n| n as i32),
            y: v.get("y").and_then(|x| x.as_i64()).map(|n| n as i32),
            end_x: v.get("end_x").and_then(|x| x.as_i64()).map(|n| n as i32),
            end_y: v.get("end_y").and_then(|x| x.as_i64()).map(|n| n as i32),
            button: v
                .get("button")
                .and_then(|x| x.as_str())
                .unwrap_or("left")
                .to_string(),
            text_input: v
                .get("text_input")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            key_combo: v
                .get("key_combo")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            scroll_dx: v.get("scroll_dx").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
            scroll_dy: v.get("scroll_dy").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
            target_selector: v
                .get("target_selector")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            app_name: v
                .get("app_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            window_title: v
                .get("window_title")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            url: v
                .get("url")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            viewport_w: v
                .get("viewport_w")
                .and_then(|x| x.as_u64())
                .map(|n| n as u32),
            viewport_h: v
                .get("viewport_h")
                .and_then(|x| x.as_u64())
                .map(|n| n as u32),
            before_media_id: v
                .get("before_media_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            after_media_id: v
                .get("after_media_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            audio_media_id: v
                .get("audio_media_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            latency_ms: v.get("latency_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            succeeded: v.get("succeeded").and_then(|x| x.as_bool()).unwrap_or(true),
            attributes,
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

/// One unified chronological event in a multimodal agent execution timeline.
#[derive(Debug, Clone)]
pub struct TimelineEvent {
    pub timestamp_ns: u64,
    pub step_index: u32,
    pub category: String, // "SPAN" | "COMPUTER_USE" | "MEDIA" | "ROBOTICS" | "MEMORY"
    pub entity_id: String,
    pub summary: String,
    pub linked_media: Vec<String>,
    pub detail: JsonValue,
}

impl TimelineEvent {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns as i64));
        m.insert("step_index".into(), JsonValue::Int(self.step_index as i64));
        m.insert("category".into(), JsonValue::String(self.category.clone()));
        m.insert("entity_id".into(), JsonValue::String(self.entity_id.clone()));
        m.insert("summary".into(), JsonValue::String(self.summary.clone()));
        m.insert(
            "linked_media".into(),
            JsonValue::Array(
                self.linked_media
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert("detail".into(), self.detail.clone());
        JsonValue::Object(m)
    }
}

/// Reconstruct a unified nanosecond-ordered multimodal timeline for a single trace,
/// interleaving spans, voice turns, GUI clicks/keystrokes, screenshots/audio/video assets & streams,
/// robotics frames, and memories.
#[allow(clippy::too_many_arguments)]
pub fn reconstruct_multimodal_timeline(
    trace_id: TraceId,
    spans: &[Span],
    actions: &[ComputerAction],
    media: &[MediaAsset],
    frames: &[SensorFrame],
    memories: &[MemoryRecord],
    voice_turns: &[VoiceTurn],
    media_tracks: &[MediaTrack],
) -> Vec<TimelineEvent> {
    let qctx = crate::query::executor::QueryExecutionContext::new(None, usize::MAX, None);
    reconstruct_multimodal_timeline_with_ctx(
        trace_id,
        spans,
        actions,
        media,
        frames,
        memories,
        voice_turns,
        media_tracks,
        &qctx,
    )
    .expect("unbounded timeline reconstruction cannot fail")
}

#[allow(clippy::too_many_arguments)]
pub fn reconstruct_multimodal_timeline_with_ctx(
    trace_id: TraceId,
    spans: &[Span],
    actions: &[ComputerAction],
    media: &[MediaAsset],
    frames: &[SensorFrame],
    memories: &[MemoryRecord],
    voice_turns: &[VoiceTurn],
    media_tracks: &[MediaTrack],
    qctx: &crate::query::executor::QueryExecutionContext,
) -> crate::error::Result<Vec<TimelineEvent>> {
    qctx.check()?;
    let mut events = Vec::new();
    let mut seen = 0usize;

    for vt in voice_turns.iter().filter(|t| t.trace_id == trace_id) {
        let mut linked = Vec::new();
        if let Some(ref trk) = vt.audio_track_id {
            let s = vt.audio_start_ms.unwrap_or(0);
            let e = vt.audio_end_ms.unwrap_or(0);
            linked.push(format!("track:{trk}[{s}..{e}ms]"));
        }
        let barge = if vt.interrupted { " [BARGE-IN]" } else { "" };
        let v2v = if vt.v2v_latency_ms > 0.0 {
            format!(" v2v={:.0}ms", vt.v2v_latency_ms)
        } else {
            String::new()
        };
        events.push(TimelineEvent {
            timestamp_ns: vt.speech_start_ns,
            step_index: vt.turn_index,
            category: "VOICE_TURN".into(),
            entity_id: vt.turn_id.clone(),
            summary: format!(
                "[{}]{}{} '{}'",
                vt.speaker.as_str(),
                v2v,
                barge,
                vt.spoken_text
            ),
            linked_media: linked,
            detail: crate::model::ids::strip_internal_rls_stamp_from_json(vt.to_json()),
        });
    }

    for trk in media_tracks.iter().filter(|t| t.trace_id == trace_id) {
        for ch in &trk.chunks {
            if ch.is_silence && ch.transcript.is_empty() {
                continue;
            }
            let extra = if !ch.transcript.is_empty() {
                format!(" transcript='{}'", ch.transcript)
            } else {
                String::new()
            };
            events.push(TimelineEvent {
                timestamp_ns: ch.timestamp_ns,
                step_index: ch.chunk_index,
                category: "MEDIA_STREAM".into(),
                entity_id: format!("{}#{}", trk.track_id, ch.chunk_index),
                summary: format!(
                    "{}/{} [{}-{}ms] {} ({}B->{}B){}",
                    trk.modality,
                    trk.track_name,
                    ch.start_ms,
                    ch.end_ms,
                    ch.encoding.as_str(),
                    ch.raw_bytes,
                    ch.stored_bytes,
                    extra
                ),
                linked_media: vec![ch.blob_hash.to_hex()],
                detail: crate::model::ids::strip_internal_rls_stamp_from_json(ch.to_json()),
            });
        }
    }

    for sp in spans.iter().filter(|s| s.trace_id == trace_id) {
        seen += 1;
        if seen.is_multiple_of(256) {
            qctx.check()?;
        }
        let summary = format!(
            "[{}] {} ({:.1}ms, ${:.4})",
            sp.kind.as_str(),
            sp.name,
            sp.duration_ns() as f64 / 1e6,
            sp.cost_usd
        );
        qctx.reserve_memory(512 + summary.len() + crate::storage::stateless_ingest::span_memory_bytes(sp))?;
        events.push(TimelineEvent {
            timestamp_ns: sp.start_ns,
            step_index: sp.step_index,
            category: "SPAN".into(),
            entity_id: sp.span_id.to_hex(),
            summary,
            linked_media: Vec::new(),
            detail: sp.to_json(),
        });
    }

    for act in actions.iter().filter(|a| a.trace_id == trace_id) {
        let mut linked = Vec::new();
        if let Some(ref b) = act.before_media_id {
            linked.push(format!("before:{b}"));
        }
        if let Some(ref a) = act.after_media_id {
            linked.push(format!("after:{a}"));
        }
        if let Some(ref au) = act.audio_media_id {
            linked.push(format!("audio:{au}"));
        }
        let coords = match (act.x, act.y) {
            (Some(x), Some(y)) => format!(" ({x},{y})"),
            _ => String::new(),
        };
        let target = if !act.target_selector.is_empty() {
            format!(" target={}", act.target_selector)
        } else if !act.url.is_empty() {
            format!(" url={}", act.url)
        } else if !act.text_input.is_empty() {
            format!(" text='{}'", act.text_input)
        } else {
            String::new()
        };
        events.push(TimelineEvent {
            timestamp_ns: act.timestamp_ns,
            step_index: act.step_index,
            category: "COMPUTER_USE".into(),
            entity_id: act.action_id.clone(),
            summary: format!(
                "{}{}{} [{}]",
                act.action_type.as_str(),
                coords,
                target,
                if act.succeeded { "OK" } else { "FAILED" }
            ),
            linked_media: linked,
            detail: crate::model::ids::strip_internal_rls_stamp_from_json(act.to_json()),
        });
    }

    for m in media.iter().filter(|m| m.trace_id == trace_id) {
        let extra = if !m.transcript.is_empty() {
            format!(" transcript='{}'", m.transcript)
        } else if !m.caption.is_empty() {
            format!(" caption='{}'", m.caption)
        } else {
            String::new()
        };
        events.push(TimelineEvent {
            timestamp_ns: m.timestamp_ns,
            step_index: m.step_index,
            category: "MEDIA".into(),
            entity_id: m.asset_id.clone(),
            summary: format!(
                "{} {} ({}B, blake3={}..){}",
                m.modality.as_str(),
                m.mime_type,
                m.byte_len,
                &m.blob_hash.to_hex()[..12],
                extra
            ),
            linked_media: vec![m.blob_hash.to_hex()],
            detail: crate::model::ids::strip_internal_rls_stamp_from_json(m.to_json()),
        });
    }

    for f in frames.iter().filter(|f| f.trace_id == trace_id) {
        events.push(TimelineEvent {
            timestamp_ns: f.timestamp_ns,
            step_index: f.step_index,
            category: "ROBOTICS".into(),
            entity_id: f.frame_id.clone(),
            summary: format!(
                "{} ep={} step={} vla={:.1}ms interlock={}",
                f.embodiment_id,
                f.episode_id,
                f.step_index,
                f.vla_latency_ms,
                f.safety_interlock_triggered
            ),
            linked_media: f.modal_blob_refs.values().map(|h| h.to_hex()).collect(),
            detail: crate::model::ids::strip_internal_rls_stamp_from_json(f.to_json()),
        });
    }

    for mem in memories.iter().filter(|m| m.source_trace_id == Some(trace_id)) {
        events.push(TimelineEvent {
            timestamp_ns: mem.recorded_ns,
            step_index: 0,
            category: "MEMORY".into(),
            entity_id: mem.memory_id.clone(),
            summary: format!("[{}] {}", mem.tier.as_str(), mem.content),
            linked_media: Vec::new(),
            detail: mem.to_json(),
        });
    }

    qctx.check()?;
    events.sort_by(|a, b| {
        a.timestamp_ns
            .cmp(&b.timestamp_ns)
            .then_with(|| a.step_index.cmp(&b.step_index))
    });
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_multimodal_timeline_linking() {
        let tid = TraceId::new_random();
        let sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: "computer_use_step".into(),
            start_ns: 1000,
            end_ns: 1500,
            ..Span::default()
        };
        let shot = MediaAsset {
            asset_id: "shot_1".into(),
            trace_id: tid,
            span_id: Some(sp.span_id),
            user_id: "u1".into(),
            step_index: 1,
            timestamp_ns: 1100,
            modality: MediaModality::Screenshot,
            mime_type: "image/png".into(),
            blob_hash: Hash256([7u8; 32]),
            byte_len: 4096,
            width: Some(1920),
            height: Some(1080),
            duration_ms: None,
            sample_rate_hz: None,
            fps: None,
            codec: "png".into(),
            transcript: String::new(),
            caption: "Checkout button visible".into(),
            storage_tier: "HOT".into(),
            attributes: BTreeMap::new(),
            rls_stamp: None,
        };
        let click = ComputerAction {
            action_id: "clk_1".into(),
            trace_id: tid,
            span_id: Some(sp.span_id),
            user_id: "u1".into(),
            step_index: 1,
            timestamp_ns: 1200,
            action_type: ComputerActionType::Click,
            x: Some(640),
            y: Some(420),
            end_x: None,
            end_y: None,
            button: "left".into(),
            text_input: String::new(),
            key_combo: String::new(),
            scroll_dx: 0,
            scroll_dy: 0,
            target_selector: "#checkout-btn".into(),
            app_name: "Chromium".into(),
            window_title: "Cart".into(),
            url: "https://shop.example/cart".into(),
            viewport_w: Some(1920),
            viewport_h: Some(1080),
            before_media_id: Some("shot_1".into()),
            after_media_id: None,
            audio_media_id: None,
            latency_ms: 18.0,
            succeeded: true,
            attributes: BTreeMap::new(),
            rls_stamp: None,
        };

        let tl = reconstruct_multimodal_timeline(tid, &[sp], &[click], &[shot], &[], &[], &[], &[]);
        assert_eq!(tl.len(), 3);
        assert_eq!(tl[0].category, "SPAN");
        assert_eq!(tl[1].category, "MEDIA");
        assert_eq!(tl[2].category, "COMPUTER_USE");
        assert_eq!(tl[2].linked_media, vec!["before:shot_1".to_string()]);
    }
}
