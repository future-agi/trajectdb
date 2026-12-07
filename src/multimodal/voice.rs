//! First-Class Real-Time Voice Agent Telemetry, Turn-Level Latency Waterfall
//! (`VAD/EOU -> STT -> LLM TTFT -> TTS TTFB -> Voice-to-Voice`), Barge-In & Unspoken-Tail
//! Tracking, Word-Level Alignment, WebRTC/SIP QoS, and Automated Voice Diagnostics.

use std::collections::BTreeMap;

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoicePipelineArch {
    /// Traditional cascaded voice pipeline: VAD/EOU -> STT/ASR -> LLM -> TTS.
    Cascaded,
    /// Native multimodal speech-to-speech (e.g. OpenAI Realtime API, Gemini Live).
    SpeechToSpeech,
    /// Hybrid pipeline (native audio understanding + custom TTS or tool-calling fallback).
    Hybrid,
}

impl VoicePipelineArch {
    pub fn as_str(&self) -> &'static str {
        match self {
            VoicePipelineArch::Cascaded => "CASCADED",
            VoicePipelineArch::SpeechToSpeech => "SPEECH_TO_SPEECH",
            VoicePipelineArch::Hybrid => "HYBRID",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "SPEECH_TO_SPEECH" | "S2S" | "REALTIME" | "NATIVE_AUDIO" => {
                VoicePipelineArch::SpeechToSpeech
            }
            "HYBRID" => VoicePipelineArch::Hybrid,
            _ => VoicePipelineArch::Cascaded,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceSpeaker {
    User,
    Agent,
    System,
    Overlap,
}

impl VoiceSpeaker {
    pub fn as_str(&self) -> &'static str {
        match self {
            VoiceSpeaker::User => "USER",
            VoiceSpeaker::Agent => "AGENT",
            VoiceSpeaker::System => "SYSTEM",
            VoiceSpeaker::Overlap => "OVERLAP",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "AGENT" | "ASSISTANT" | "BOT" | "AI" => VoiceSpeaker::Agent,
            "SYSTEM" | "IVR" => VoiceSpeaker::System,
            "OVERLAP" | "BOTH" | "CROSSTALK" => VoiceSpeaker::Overlap,
            _ => VoiceSpeaker::User,
        }
    }
}

/// Word-level audio alignment timestamp (enables jumping directly to the exact millisecond
/// of a hallucination, mispronunciation, or interruption inside the audio `MediaTrack`).
#[derive(Debug, Clone, PartialEq)]
pub struct WordTimestamp {
    pub word: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub confidence: f64,
    pub speaker_id: String,
}

impl WordTimestamp {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("word".into(), JsonValue::String(self.word.clone()));
        m.insert("start_ms".into(), JsonValue::Int(self.start_ms as i64));
        m.insert("end_ms".into(), JsonValue::Int(self.end_ms as i64));
        m.insert("confidence".into(), JsonValue::Float(self.confidence));
        if !self.speaker_id.is_empty() {
            m.insert(
                "speaker_id".into(),
                JsonValue::String(self.speaker_id.clone()),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Self {
        Self {
            word: v
                .get("word")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            start_ms: v.get("start_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            end_ms: v.get("end_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            confidence: v.get("confidence").and_then(|x| x.as_f64()).unwrap_or(1.0),
            speaker_id: v
                .get("speaker_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        }
    }
}

/// Call / Room / Voice Session metadata, transport QoS, and aggregate speech dynamics.
#[derive(Debug, Clone, PartialEq)]
pub struct VoiceSession {
    pub session_id: String,
    pub trace_id: TraceId,
    pub conversation_id: String,
    pub user_id: String,
    /// e.g. `"webrtc"`, `"sip"`, `"pstn"`, `"websocket"`, `"livekit"`, `"pipecat"`.
    pub transport: String,
    /// `"inbound"` | `"outbound"` | `"interactive"`
    pub direction: String,
    pub pipeline_arch: VoicePipelineArch,
    pub codec: String,
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub stt_provider: String,
    pub llm_model: String,
    pub tts_provider: String,
    pub voice_id: String,
    pub language: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub duration_ms: u64,
    pub user_talk_ms: u64,
    pub agent_talk_ms: u64,
    pub overlap_ms: u64,
    pub longest_dead_air_ms: u64,
    /// WebRTC / VoIP network & acoustic Quality of Service (QoS).
    pub packet_loss_pct: f64,
    pub jitter_ms: f64,
    pub rtt_ms: f64,
    /// Mean Opinion Score (1.0 - 5.0); `None` when not reported (never defaulted to a fake score!).
    pub mos_score: Option<f64>,
    pub snr_db: f64,
    pub hangup_reason: String,
    pub total_cost_usd: f64,
    pub attributes: BTreeMap<String, JsonValue>,
}

impl Default for VoiceSession {
    fn default() -> Self {
        let now = now_unix_nanos();
        Self {
            session_id: format!("vs_{}", SpanId::new_random().to_hex()),
            trace_id: TraceId::new_random(),
            conversation_id: String::new(),
            user_id: String::new(),
            transport: "webrtc".into(),
            direction: "inbound".into(),
            pipeline_arch: VoicePipelineArch::Cascaded,
            codec: "pcm16".into(),
            sample_rate_hz: 16_000,
            channels: 1,
            stt_provider: String::new(),
            llm_model: String::new(),
            tts_provider: String::new(),
            voice_id: String::new(),
            language: "en-US".into(),
            start_ns: now,
            end_ns: now,
            duration_ms: 0,
            user_talk_ms: 0,
            agent_talk_ms: 0,
            overlap_ms: 0,
            longest_dead_air_ms: 0,
            packet_loss_pct: 0.0,
            jitter_ms: 0.0,
            rtt_ms: 0.0,
            mos_score: None,
            snr_db: 25.0,
            hangup_reason: "completed".into(),
            total_cost_usd: 0.0,
            attributes: BTreeMap::new(),
        }
    }
}

impl VoiceSession {
    pub fn lsm_key(&self) -> String {
        format!("{}:{}", self.trace_id.to_hex(), self.session_id)
    }

    pub fn talk_to_listen_ratio(&self) -> f64 {
        if self.user_talk_ms == 0 {
            if self.agent_talk_ms > 0 {
                self.agent_talk_ms as f64
            } else {
                0.0
            }
        } else {
            (self.agent_talk_ms as f64) / (self.user_talk_ms as f64)
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "session_id".into(),
            JsonValue::String(self.session_id.clone()),
        );
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        m.insert(
            "conversation_id".into(),
            JsonValue::String(self.conversation_id.clone()),
        );
        m.insert("user_id".into(), JsonValue::String(self.user_id.clone()));
        m.insert("transport".into(), JsonValue::String(self.transport.clone()));
        m.insert("direction".into(), JsonValue::String(self.direction.clone()));
        m.insert(
            "pipeline_arch".into(),
            JsonValue::String(self.pipeline_arch.as_str().into()),
        );
        m.insert("codec".into(), JsonValue::String(self.codec.clone()));
        m.insert(
            "sample_rate_hz".into(),
            JsonValue::Int(self.sample_rate_hz as i64),
        );
        m.insert("channels".into(), JsonValue::Int(self.channels as i64));
        m.insert(
            "stt_provider".into(),
            JsonValue::String(self.stt_provider.clone()),
        );
        m.insert("llm_model".into(), JsonValue::String(self.llm_model.clone()));
        m.insert(
            "tts_provider".into(),
            JsonValue::String(self.tts_provider.clone()),
        );
        m.insert("voice_id".into(), JsonValue::String(self.voice_id.clone()));
        m.insert("language".into(), JsonValue::String(self.language.clone()));
        m.insert("start_ns".into(), JsonValue::Int(self.start_ns as i64));
        m.insert("end_ns".into(), JsonValue::Int(self.end_ns as i64));
        m.insert("duration_ms".into(), JsonValue::Int(self.duration_ms as i64));
        m.insert(
            "user_talk_ms".into(),
            JsonValue::Int(self.user_talk_ms as i64),
        );
        m.insert(
            "agent_talk_ms".into(),
            JsonValue::Int(self.agent_talk_ms as i64),
        );
        m.insert("overlap_ms".into(), JsonValue::Int(self.overlap_ms as i64));
        m.insert(
            "longest_dead_air_ms".into(),
            JsonValue::Int(self.longest_dead_air_ms as i64),
        );
        m.insert(
            "packet_loss_pct".into(),
            JsonValue::Float(self.packet_loss_pct),
        );
        m.insert("jitter_ms".into(), JsonValue::Float(self.jitter_ms));
        m.insert("rtt_ms".into(), JsonValue::Float(self.rtt_ms));
        if let Some(mos) = self.mos_score {
            m.insert("mos_score".into(), JsonValue::Float(mos));
        }
        m.insert("snr_db".into(), JsonValue::Float(self.snr_db));
        m.insert(
            "hangup_reason".into(),
            JsonValue::String(self.hangup_reason.clone()),
        );
        m.insert(
            "total_cost_usd".into(),
            JsonValue::Float(self.total_cost_usd),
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
        let start_ns = v.get("start_ns").and_then(|x| x.as_u64()).unwrap_or(now);
        let end_ns = v.get("end_ns").and_then(|x| x.as_u64()).unwrap_or(start_ns);
        let duration_ms = v
            .get("duration_ms")
            .and_then(|x| x.as_u64())
            .unwrap_or_else(|| end_ns.saturating_sub(start_ns) / 1_000_000);
        let attributes = match v.get("attributes") {
            Some(JsonValue::Object(m)) => m.clone(),
            _ => BTreeMap::new(),
        };
        Ok(Self {
            session_id: v
                .get("session_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("vs_{}", SpanId::new_random().to_hex())),
            trace_id,
            conversation_id: v
                .get("conversation_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            user_id: v
                .get("user_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            transport: v
                .get("transport")
                .and_then(|x| x.as_str())
                .unwrap_or("webrtc")
                .to_string(),
            direction: v
                .get("direction")
                .and_then(|x| x.as_str())
                .unwrap_or("inbound")
                .to_string(),
            pipeline_arch: VoicePipelineArch::from_str_loose(
                v.get("pipeline_arch")
                    .and_then(|x| x.as_str())
                    .unwrap_or("CASCADED"),
            ),
            codec: v
                .get("codec")
                .and_then(|x| x.as_str())
                .unwrap_or("pcm16")
                .to_string(),
            sample_rate_hz: v
                .get("sample_rate_hz")
                .and_then(|x| x.as_u64())
                .unwrap_or(16_000) as u32,
            channels: v.get("channels").and_then(|x| x.as_u64()).unwrap_or(1) as u16,
            stt_provider: v
                .get("stt_provider")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            llm_model: v
                .get("llm_model")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            tts_provider: v
                .get("tts_provider")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            voice_id: v
                .get("voice_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            language: v
                .get("language")
                .and_then(|x| x.as_str())
                .unwrap_or("en-US")
                .to_string(),
            start_ns,
            end_ns,
            duration_ms,
            user_talk_ms: v.get("user_talk_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            agent_talk_ms: v.get("agent_talk_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            overlap_ms: v.get("overlap_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            longest_dead_air_ms: v
                .get("longest_dead_air_ms")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            packet_loss_pct: v
                .get("packet_loss_pct")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            jitter_ms: v.get("jitter_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            rtt_ms: v.get("rtt_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            mos_score: v.get("mos_score").and_then(|x| x.as_f64()),
            snr_db: v.get("snr_db").and_then(|x| x.as_f64()).unwrap_or(25.0),
            hangup_reason: v
                .get("hangup_reason")
                .and_then(|x| x.as_str())
                .unwrap_or("completed")
                .to_string(),
            total_cost_usd: v
                .get("total_cost_usd")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            attributes,
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// One conversational voice turn capturing the exact sub-second waterfall
/// (`VAD/EOU -> STT -> LLM TTFT -> TTS TTFB -> Voice-to-Voice`), barge-in / unspoken-tail
/// divergence, prosody/acoustics, word-level audio alignment, and optional cross-modal embedding.
#[derive(Debug, Clone, PartialEq)]
pub struct VoiceTurn {
    pub turn_id: String,
    pub session_id: String,
    pub trace_id: TraceId,
    pub span_id: Option<SpanId>,
    pub user_id: String,
    pub turn_index: u32,
    pub speaker: VoiceSpeaker,
    /// Exact nanosecond timestamps across the real-time voice pipeline.
    pub speech_start_ns: u64,
    pub speech_end_ns: u64,
    pub eou_detected_ns: Option<u64>,
    pub stt_final_ns: Option<u64>,
    pub llm_first_token_ns: Option<u64>,
    pub tts_first_audio_ns: Option<u64>,
    pub playback_end_ns: Option<u64>,
    /// Pipeline component latencies in milliseconds (auto-derived from timestamps if 0).
    pub vad_eou_ms: f64,
    pub stt_latency_ms: f64,
    pub llm_ttft_ms: f64,
    pub tts_ttfb_ms: f64,
    /// End-to-end Voice-to-Voice latency (User end-of-speech -> First audible agent audio byte).
    pub v2v_latency_ms: f64,
    pub duration_ms: f64,
    /// Barge-in / Interruption telemetry.
    pub interrupted: bool,
    pub false_interruption: bool,
    pub interrupted_at_ms: Option<u64>,
    pub overlap_ms: u64,
    /// What was actually heard/spoken over audio vs. full LLM-generated text (captures cut-off tail!).
    pub spoken_text: String,
    pub generated_text: String,
    /// Speech recognition & prosody telemetry.
    pub asr_confidence: f64,
    pub wer_estimate: Option<f64>,
    pub emotion: String,
    pub sentiment_score: f64,
    pub speaking_rate_wpm: f64,
    /// Acoustic signal quality (populated from DSP or WebRTC stats).
    pub rms_dbfs: Option<f64>,
    pub peak_dbfs: Option<f64>,
    pub snr_db: Option<f64>,
    pub clipping_samples: u64,
    /// Direct slice pointer into `MediaTrack` for exact millisecond playback.
    pub audio_track_id: Option<String>,
    pub audio_start_ms: Option<u64>,
    pub audio_end_ms: Option<u64>,
    /// Word-level alignment timestamps.
    pub words: Vec<WordTimestamp>,
    /// Optional audio/multimodal dense vector embedding (e.g. CLAP / Whisper / HuBERT / WavLM).
    pub embedding: Option<Vec<f32>>,
    pub attributes: BTreeMap<String, JsonValue>,
}

impl Default for VoiceTurn {
    fn default() -> Self {
        let now = now_unix_nanos();
        Self {
            turn_id: format!("vt_{}", SpanId::new_random().to_hex()),
            session_id: String::new(),
            trace_id: TraceId::new_random(),
            span_id: None,
            user_id: String::new(),
            turn_index: 0,
            speaker: VoiceSpeaker::Agent,
            speech_start_ns: now,
            speech_end_ns: now,
            eou_detected_ns: None,
            stt_final_ns: None,
            llm_first_token_ns: None,
            tts_first_audio_ns: None,
            playback_end_ns: None,
            vad_eou_ms: 0.0,
            stt_latency_ms: 0.0,
            llm_ttft_ms: 0.0,
            tts_ttfb_ms: 0.0,
            v2v_latency_ms: 0.0,
            duration_ms: 0.0,
            interrupted: false,
            false_interruption: false,
            interrupted_at_ms: None,
            overlap_ms: 0,
            spoken_text: String::new(),
            generated_text: String::new(),
            asr_confidence: 1.0,
            wer_estimate: None,
            emotion: "neutral".into(),
            sentiment_score: 0.0,
            speaking_rate_wpm: 0.0,
            rms_dbfs: None,
            peak_dbfs: None,
            snr_db: None,
            clipping_samples: 0,
            audio_track_id: None,
            audio_start_ms: None,
            audio_end_ms: None,
            words: Vec::new(),
            embedding: None,
            attributes: BTreeMap::new(),
        }
    }
}

impl VoiceTurn {
    pub fn lsm_key(&self) -> String {
        format!(
            "{}:{:06}:{}",
            self.trace_id.to_hex(),
            self.turn_index,
            self.turn_id
        )
    }

    /// Derive missing latency waterfall fields from nanosecond timestamps if not supplied explicitly.
    pub fn normalize_latencies(&mut self) {
        if self.vad_eou_ms <= 0.0
            && let Some(eou) = self.eou_detected_ns
            && eou >= self.speech_end_ns
        {
            self.vad_eou_ms = (eou - self.speech_end_ns) as f64 / 1e6;
        }
        if self.stt_latency_ms <= 0.0
            && let (Some(eou), Some(stt)) = (self.eou_detected_ns, self.stt_final_ns)
            && stt >= eou
        {
            self.stt_latency_ms = (stt - eou) as f64 / 1e6;
        }
        if self.llm_ttft_ms <= 0.0
            && let (Some(stt), Some(llm)) = (self.stt_final_ns, self.llm_first_token_ns)
            && llm >= stt
        {
            self.llm_ttft_ms = (llm - stt) as f64 / 1e6;
        }
        if self.tts_ttfb_ms <= 0.0
            && let (Some(llm), Some(tts)) = (self.llm_first_token_ns, self.tts_first_audio_ns)
            && tts >= llm
        {
            self.tts_ttfb_ms = (tts - llm) as f64 / 1e6;
        }
        if self.v2v_latency_ms <= 0.0 {
            if let Some(tts) = self.tts_first_audio_ns
                && tts >= self.speech_end_ns
                && self.speech_end_ns > 0
            {
                self.v2v_latency_ms = (tts - self.speech_end_ns) as f64 / 1e6;
            } else {
                let sum = self.vad_eou_ms + self.stt_latency_ms + self.llm_ttft_ms + self.tts_ttfb_ms;
                if sum > 0.0 {
                    self.v2v_latency_ms = sum;
                }
            }
        }
        if self.duration_ms <= 0.0 && self.speech_end_ns > self.speech_start_ns {
            self.duration_ms = (self.speech_end_ns - self.speech_start_ns) as f64 / 1e6;
        }
        if self.speaking_rate_wpm <= 0.0 && self.duration_ms > 500.0 && !self.spoken_text.is_empty()
        {
            let words = self.spoken_text.split_whitespace().count() as f64;
            self.speaking_rate_wpm = words / (self.duration_ms / 60_000.0);
        }
    }

    /// Number of LLM-generated characters that were cut off before the user ever heard them
    /// (critical for voice RL/evals and preventing conversational context desynchronization!).
    pub fn unspoken_tail_chars(&self) -> usize {
        if self.generated_text.len() > self.spoken_text.len() {
            self.generated_text.len() - self.spoken_text.len()
        } else {
            0
        }
    }

    pub fn searchable_text(&self) -> String {
        let mut parts = vec![self.speaker.as_str().to_string(), self.emotion.clone()];
        if !self.spoken_text.is_empty() {
            parts.push(self.spoken_text.clone());
        }
        if !self.generated_text.is_empty() && self.generated_text != self.spoken_text {
            parts.push(self.generated_text.clone());
        }
        parts.join(" ")
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("turn_id".into(), JsonValue::String(self.turn_id.clone()));
        m.insert(
            "session_id".into(),
            JsonValue::String(self.session_id.clone()),
        );
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        if let Some(s) = self.span_id {
            m.insert("span_id".into(), JsonValue::String(s.to_hex()));
        }
        m.insert("user_id".into(), JsonValue::String(self.user_id.clone()));
        m.insert("turn_index".into(), JsonValue::Int(self.turn_index as i64));
        m.insert(
            "speaker".into(),
            JsonValue::String(self.speaker.as_str().into()),
        );
        m.insert(
            "speech_start_ns".into(),
            JsonValue::Int(self.speech_start_ns as i64),
        );
        m.insert(
            "speech_end_ns".into(),
            JsonValue::Int(self.speech_end_ns as i64),
        );
        if let Some(v) = self.eou_detected_ns {
            m.insert("eou_detected_ns".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.stt_final_ns {
            m.insert("stt_final_ns".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.llm_first_token_ns {
            m.insert("llm_first_token_ns".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.tts_first_audio_ns {
            m.insert("tts_first_audio_ns".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.playback_end_ns {
            m.insert("playback_end_ns".into(), JsonValue::Int(v as i64));
        }
        m.insert("vad_eou_ms".into(), JsonValue::Float(self.vad_eou_ms));
        m.insert(
            "stt_latency_ms".into(),
            JsonValue::Float(self.stt_latency_ms),
        );
        m.insert("llm_ttft_ms".into(), JsonValue::Float(self.llm_ttft_ms));
        m.insert("tts_ttfb_ms".into(), JsonValue::Float(self.tts_ttfb_ms));
        m.insert(
            "v2v_latency_ms".into(),
            JsonValue::Float(self.v2v_latency_ms),
        );
        m.insert("duration_ms".into(), JsonValue::Float(self.duration_ms));
        m.insert("interrupted".into(), JsonValue::Bool(self.interrupted));
        m.insert(
            "false_interruption".into(),
            JsonValue::Bool(self.false_interruption),
        );
        if let Some(v) = self.interrupted_at_ms {
            m.insert("interrupted_at_ms".into(), JsonValue::Int(v as i64));
        }
        m.insert("overlap_ms".into(), JsonValue::Int(self.overlap_ms as i64));
        m.insert(
            "spoken_text".into(),
            JsonValue::String(self.spoken_text.clone()),
        );
        m.insert(
            "generated_text".into(),
            JsonValue::String(self.generated_text.clone()),
        );
        m.insert(
            "unspoken_tail_chars".into(),
            JsonValue::Int(self.unspoken_tail_chars() as i64),
        );
        m.insert(
            "asr_confidence".into(),
            JsonValue::Float(self.asr_confidence),
        );
        if let Some(w) = self.wer_estimate {
            m.insert("wer_estimate".into(), JsonValue::Float(w));
        }
        m.insert("emotion".into(), JsonValue::String(self.emotion.clone()));
        m.insert(
            "sentiment_score".into(),
            JsonValue::Float(self.sentiment_score),
        );
        m.insert(
            "speaking_rate_wpm".into(),
            JsonValue::Float(self.speaking_rate_wpm),
        );
        if let Some(v) = self.rms_dbfs {
            m.insert("rms_dbfs".into(), JsonValue::Float(v));
        }
        if let Some(v) = self.peak_dbfs {
            m.insert("peak_dbfs".into(), JsonValue::Float(v));
        }
        if let Some(v) = self.snr_db {
            m.insert("snr_db".into(), JsonValue::Float(v));
        }
        m.insert(
            "clipping_samples".into(),
            JsonValue::Int(self.clipping_samples as i64),
        );
        if let Some(ref tid) = self.audio_track_id {
            m.insert("audio_track_id".into(), JsonValue::String(tid.clone()));
        }
        if let Some(v) = self.audio_start_ms {
            m.insert("audio_start_ms".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.audio_end_ms {
            m.insert("audio_end_ms".into(), JsonValue::Int(v as i64));
        }
        if !self.words.is_empty() {
            m.insert(
                "words".into(),
                JsonValue::Array(self.words.iter().map(|w| w.to_json()).collect()),
            );
        }
        if let Some(ref emb) = self.embedding {
            m.insert(
                "embedding".into(),
                JsonValue::Array(emb.iter().map(|&f| JsonValue::Float(f as f64)).collect()),
            );
        }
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
        let words = match v.get("words") {
            Some(JsonValue::Array(arr)) => arr.iter().map(WordTimestamp::from_json).collect(),
            _ => Vec::new(),
        };
        let embedding = match v.get("embedding") {
            Some(JsonValue::Array(arr)) => {
                let mut vec = Vec::with_capacity(arr.len());
                for x in arr {
                    if let Some(f) = x.as_f64() {
                        vec.push(f as f32);
                    }
                }
                if vec.is_empty() { None } else { Some(vec) }
            }
            _ => None,
        };
        let attributes = match v.get("attributes") {
            Some(JsonValue::Object(m)) => m.clone(),
            _ => BTreeMap::new(),
        };
        let mut turn = Self {
            turn_id: v
                .get("turn_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("vt_{}", SpanId::new_random().to_hex())),
            session_id: v
                .get("session_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            trace_id,
            span_id,
            user_id: v
                .get("user_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            turn_index: v.get("turn_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            speaker: VoiceSpeaker::from_str_loose(
                v.get("speaker").and_then(|x| x.as_str()).unwrap_or("AGENT"),
            ),
            speech_start_ns: v
                .get("speech_start_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(now),
            speech_end_ns: v
                .get("speech_end_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(now),
            eou_detected_ns: v.get("eou_detected_ns").and_then(|x| x.as_u64()),
            stt_final_ns: v.get("stt_final_ns").and_then(|x| x.as_u64()),
            llm_first_token_ns: v.get("llm_first_token_ns").and_then(|x| x.as_u64()),
            tts_first_audio_ns: v.get("tts_first_audio_ns").and_then(|x| x.as_u64()),
            playback_end_ns: v.get("playback_end_ns").and_then(|x| x.as_u64()),
            vad_eou_ms: v.get("vad_eou_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            stt_latency_ms: v
                .get("stt_latency_ms")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            llm_ttft_ms: v.get("llm_ttft_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            tts_ttfb_ms: v.get("tts_ttfb_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            v2v_latency_ms: v
                .get("v2v_latency_ms")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            duration_ms: v.get("duration_ms").and_then(|x| x.as_f64()).unwrap_or(0.0),
            interrupted: v
                .get("interrupted")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            false_interruption: v
                .get("false_interruption")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            interrupted_at_ms: v.get("interrupted_at_ms").and_then(|x| x.as_u64()),
            overlap_ms: v.get("overlap_ms").and_then(|x| x.as_u64()).unwrap_or(0),
            spoken_text: v
                .get("spoken_text")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            generated_text: v
                .get("generated_text")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            asr_confidence: v
                .get("asr_confidence")
                .and_then(|x| x.as_f64())
                .unwrap_or(1.0),
            wer_estimate: v.get("wer_estimate").and_then(|x| x.as_f64()),
            emotion: v
                .get("emotion")
                .and_then(|x| x.as_str())
                .unwrap_or("neutral")
                .to_string(),
            sentiment_score: v
                .get("sentiment_score")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            speaking_rate_wpm: v
                .get("speaking_rate_wpm")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            rms_dbfs: v.get("rms_dbfs").and_then(|x| x.as_f64()),
            peak_dbfs: v.get("peak_dbfs").and_then(|x| x.as_f64()),
            snr_db: v.get("snr_db").and_then(|x| x.as_f64()),
            clipping_samples: v
                .get("clipping_samples")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            audio_track_id: v
                .get("audio_track_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            audio_start_ms: v.get("audio_start_ms").and_then(|x| x.as_u64()),
            audio_end_ms: v.get("audio_end_ms").and_then(|x| x.as_u64()),
            words,
            embedding,
            attributes,
        };
        turn.normalize_latencies();
        Ok(turn)
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// Automated Voice Agent Pipeline Diagnostics Report (`ANALYZE VOICE`).
#[derive(Debug, Clone)]
pub struct VoiceDiagnosticsReport {
    pub target_id: String,
    pub total_turns: usize,
    pub agent_turns: usize,
    pub user_turns: usize,
    pub p50_v2v_ms: f64,
    pub p95_v2v_ms: f64,
    pub avg_vad_eou_ms: f64,
    pub avg_stt_ms: f64,
    pub avg_llm_ttft_ms: f64,
    pub avg_tts_ttfb_ms: f64,
    pub primary_bottleneck: String,
    pub barge_in_count: usize,
    pub false_interruption_count: usize,
    pub barge_in_rate: f64,
    pub total_overlap_ms: u64,
    pub total_unspoken_tail_chars: usize,
    pub longest_dead_air_ms: u64,
    pub talk_to_listen_ratio: f64,
    pub avg_asr_confidence: f64,
    pub total_clipping_samples: u64,
    pub mos_score: Option<f64>,
    pub packet_loss_pct: f64,
    pub anomalies: Vec<String>,
}

impl VoiceDiagnosticsReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("target_id".into(), JsonValue::String(self.target_id.clone()));
        m.insert("total_turns".into(), JsonValue::Int(self.total_turns as i64));
        m.insert("agent_turns".into(), JsonValue::Int(self.agent_turns as i64));
        m.insert("user_turns".into(), JsonValue::Int(self.user_turns as i64));
        m.insert("p50_v2v_ms".into(), JsonValue::Float(self.p50_v2v_ms));
        m.insert("p95_v2v_ms".into(), JsonValue::Float(self.p95_v2v_ms));
        m.insert("avg_vad_eou_ms".into(), JsonValue::Float(self.avg_vad_eou_ms));
        m.insert("avg_stt_ms".into(), JsonValue::Float(self.avg_stt_ms));
        m.insert(
            "avg_llm_ttft_ms".into(),
            JsonValue::Float(self.avg_llm_ttft_ms),
        );
        m.insert(
            "avg_tts_ttfb_ms".into(),
            JsonValue::Float(self.avg_tts_ttfb_ms),
        );
        m.insert(
            "primary_bottleneck".into(),
            JsonValue::String(self.primary_bottleneck.clone()),
        );
        m.insert(
            "barge_in_count".into(),
            JsonValue::Int(self.barge_in_count as i64),
        );
        m.insert(
            "false_interruption_count".into(),
            JsonValue::Int(self.false_interruption_count as i64),
        );
        m.insert("barge_in_rate".into(), JsonValue::Float(self.barge_in_rate));
        m.insert(
            "total_overlap_ms".into(),
            JsonValue::Int(self.total_overlap_ms as i64),
        );
        m.insert(
            "total_unspoken_tail_chars".into(),
            JsonValue::Int(self.total_unspoken_tail_chars as i64),
        );
        m.insert(
            "longest_dead_air_ms".into(),
            JsonValue::Int(self.longest_dead_air_ms as i64),
        );
        m.insert(
            "talk_to_listen_ratio".into(),
            JsonValue::Float(self.talk_to_listen_ratio),
        );
        m.insert(
            "avg_asr_confidence".into(),
            JsonValue::Float(self.avg_asr_confidence),
        );
        m.insert(
            "total_clipping_samples".into(),
            JsonValue::Int(self.total_clipping_samples as i64),
        );
        if let Some(mos) = self.mos_score {
            m.insert("mos_score".into(), JsonValue::Float(mos));
        } else {
            m.insert("mos_score".into(), JsonValue::Null);
        }
        m.insert(
            "packet_loss_pct".into(),
            JsonValue::Float(self.packet_loss_pct),
        );
        m.insert(
            "anomalies".into(),
            JsonValue::Array(
                self.anomalies
                    .iter()
                    .map(|a| JsonValue::String(a.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

fn percentile_sorted(vals: &mut [f64], p: f64) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let idx = ((vals.len() - 1) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    vals[idx.min(vals.len() - 1)]
}

/// Analyze a voice session & its turns to pinpoint latency bottlenecks, barge-in storms,
/// unspoken LLM context tails, dead air, crosstalk, and acoustic/network QoS issues.
pub fn analyze_voice_session(
    target_id: &str,
    session: Option<&VoiceSession>,
    turns: &[VoiceTurn],
) -> VoiceDiagnosticsReport {
    let mut sorted_turns = turns.to_vec();
    sorted_turns.sort_by_key(|t| (t.turn_index, t.speech_start_ns));

    let mut v2v = Vec::new();
    let mut vad_sum = 0.0;
    let mut stt_sum = 0.0;
    let mut llm_sum = 0.0;
    let mut tts_sum = 0.0;
    let mut waterfall_n = 0usize;

    let mut agent_turns = 0usize;
    let mut user_turns = 0usize;
    let mut barge_in_count = 0usize;
    let mut false_interruption_count = 0usize;
    let mut total_overlap_ms = session.map(|s| s.overlap_ms).unwrap_or(0);
    let mut total_unspoken_tail_chars = 0usize;
    let mut longest_dead_air_ms = session.map(|s| s.longest_dead_air_ms).unwrap_or(0);
    let mut asr_sum = 0.0;
    let mut asr_n = 0usize;
    let mut total_clipping_samples = 0u64;
    let mut min_snr_db = session.map(|s| s.snr_db).unwrap_or(30.0);
    let mut user_talk_ms = session.map(|s| s.user_talk_ms).unwrap_or(0);
    let mut agent_talk_ms = session.map(|s| s.agent_talk_ms).unwrap_or(0);
    let mut derived_user_ms = 0u64;
    let mut derived_agent_ms = 0u64;

    let mut prev_end_ns: Option<u64> = None;
    for t in &sorted_turns {
        match t.speaker {
            VoiceSpeaker::Agent => {
                agent_turns += 1;
                derived_agent_ms += t.duration_ms.max(0.0) as u64;
                if t.v2v_latency_ms > 0.0 {
                    v2v.push(t.v2v_latency_ms);
                    vad_sum += t.vad_eou_ms;
                    stt_sum += t.stt_latency_ms;
                    llm_sum += t.llm_ttft_ms;
                    tts_sum += t.tts_ttfb_ms;
                    waterfall_n += 1;
                }
            }
            VoiceSpeaker::User => {
                user_turns += 1;
                derived_user_ms += t.duration_ms.max(0.0) as u64;
                asr_sum += t.asr_confidence;
                asr_n += 1;
            }
            _ => {}
        }
        if t.interrupted {
            barge_in_count += 1;
        }
        if t.false_interruption {
            false_interruption_count += 1;
        }
        total_overlap_ms = total_overlap_ms.max(total_overlap_ms.saturating_add(t.overlap_ms));
        total_unspoken_tail_chars += t.unspoken_tail_chars();
        total_clipping_samples += t.clipping_samples;
        if let Some(snr) = t.snr_db {
            min_snr_db = min_snr_db.min(snr);
        }
        if let Some(pe) = prev_end_ns
            && t.speech_start_ns > pe
        {
            let gap_ms = (t.speech_start_ns - pe) / 1_000_000;
            if gap_ms > longest_dead_air_ms {
                longest_dead_air_ms = gap_ms;
            }
        }
        let end_ref = t.playback_end_ns.unwrap_or(t.speech_end_ns);
        prev_end_ns = Some(prev_end_ns.map_or(end_ref, |p| p.max(end_ref)));
    }

    if user_talk_ms == 0 {
        user_talk_ms = derived_user_ms;
    }
    if agent_talk_ms == 0 {
        agent_talk_ms = derived_agent_ms;
    }
    let talk_to_listen_ratio = if user_talk_ms == 0 {
        0.0
    } else {
        (agent_talk_ms as f64) / (user_talk_ms as f64)
    };

    let p50_v2v_ms = percentile_sorted(&mut v2v, 0.50);
    let p95_v2v_ms = percentile_sorted(&mut v2v, 0.95);
    let denom = waterfall_n.max(1) as f64;
    let avg_vad_eou_ms = vad_sum / denom;
    let avg_stt_ms = stt_sum / denom;
    let avg_llm_ttft_ms = llm_sum / denom;
    let avg_tts_ttfb_ms = tts_sum / denom;

    let components = [
        ("VAD_EOU", avg_vad_eou_ms),
        ("STT", avg_stt_ms),
        ("LLM_TTFT", avg_llm_ttft_ms),
        ("TTS_TTFB", avg_tts_ttfb_ms),
    ];
    let primary_bottleneck = components
        .iter()
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .filter(|(_, v)| *v > 0.0)
        .map(|(k, _)| (*k).to_string())
        .unwrap_or_else(|| "NONE".into());

    let barge_in_rate = if agent_turns == 0 {
        0.0
    } else {
        (barge_in_count as f64) / (agent_turns as f64)
    };
    let avg_asr_confidence = if asr_n == 0 {
        1.0
    } else {
        asr_sum / (asr_n as f64)
    };
    let mos_score = session.and_then(|s| s.mos_score);
    let packet_loss_pct = session.map(|s| s.packet_loss_pct).unwrap_or(0.0);

    let mut anomalies = Vec::new();
    if p95_v2v_ms > 1200.0 {
        anomalies.push(format!(
            "HIGH_V2V_LATENCY(p95={p95_v2v_ms:.0}ms,bottleneck={primary_bottleneck})"
        ));
    }
    if barge_in_rate >= 0.4 && barge_in_count >= 2 {
        anomalies.push(format!(
            "BARGE_IN_STORM(count={barge_in_count},rate={:.0}%)",
            barge_in_rate * 100.0
        ));
    }
    if false_interruption_count >= 1 {
        anomalies.push(format!(
            "FALSE_INTERRUPTION_DETECTED(count={false_interruption_count})"
        ));
    }
    if total_unspoken_tail_chars >= 60 {
        anomalies.push(format!(
            "UNSPOKEN_CONTEXT_DESYNC(cut_off_chars={total_unspoken_tail_chars})"
        ));
    }
    if longest_dead_air_ms >= 3000 {
        anomalies.push(format!("DEAD_AIR_DETECTED(max_gap={longest_dead_air_ms}ms)"));
    }
    if total_overlap_ms >= 1500 {
        anomalies.push(format!("CROSSTALK_OVERLAP({total_overlap_ms}ms)"));
    }
    if total_clipping_samples > 0 {
        anomalies.push(format!("AUDIO_CLIPPING(samples={total_clipping_samples})"));
    }
    if min_snr_db < 10.0 {
        anomalies.push(format!("LOW_SNR({min_snr_db:.1}dB)"));
    }
    if packet_loss_pct >= 2.0 {
        anomalies.push(format!("HIGH_PACKET_LOSS({packet_loss_pct:.1}%)"));
    }
    if let Some(mos) = mos_score
        && mos < 3.5
    {
        anomalies.push(format!("LOW_MOS({mos:.2})"));
    }
    if avg_asr_confidence < 0.75 {
        anomalies.push(format!("LOW_ASR_CONFIDENCE({avg_asr_confidence:.2})"));
    }

    VoiceDiagnosticsReport {
        target_id: target_id.to_string(),
        total_turns: sorted_turns.len(),
        agent_turns,
        user_turns,
        p50_v2v_ms,
        p95_v2v_ms,
        avg_vad_eou_ms,
        avg_stt_ms,
        avg_llm_ttft_ms,
        avg_tts_ttfb_ms,
        primary_bottleneck,
        barge_in_count,
        false_interruption_count,
        barge_in_rate,
        total_overlap_ms,
        total_unspoken_tail_chars,
        longest_dead_air_ms,
        talk_to_listen_ratio,
        avg_asr_confidence,
        total_clipping_samples,
        mos_score,
        packet_loss_pct,
        anomalies,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_voice_waterfall_derivation_and_diagnostics() {
        let tid = TraceId::new_random();
        let sess = VoiceSession {
            session_id: "call_001".into(),
            trace_id: tid,
            user_id: "alice".into(),
            mos_score: Some(3.1),
            packet_loss_pct: 3.5,
            snr_db: 8.5,
            ..VoiceSession::default()
        };
        let t0_base = 1_700_000_000_000_000_000u64;
        let mut t1 = VoiceTurn {
            turn_id: "vt_1".into(),
            session_id: "call_001".into(),
            trace_id: tid,
            turn_index: 1,
            speaker: VoiceSpeaker::User,
            speech_start_ns: t0_base,
            speech_end_ns: t0_base + 2_000_000_000,
            spoken_text: "Cancel my subscription right now".into(),
            asr_confidence: 0.70,
            ..VoiceTurn::default()
        };
        t1.normalize_latencies();

        let mut t2 = VoiceTurn {
            turn_id: "vt_2".into(),
            session_id: "call_001".into(),
            trace_id: tid,
            turn_index: 2,
            speaker: VoiceSpeaker::Agent,
            speech_start_ns: t0_base + 6_000_000_000, // 4s dead air gap!
            speech_end_ns: t0_base + 2_000_000_000,   // user EOU ref
            eou_detected_ns: Some(t0_base + 2_350_000_000), // 350ms VAD
            stt_final_ns: Some(t0_base + 2_550_000_000),    // 200ms STT
            llm_first_token_ns: Some(t0_base + 3_450_000_000), // 900ms LLM bottleneck!
            tts_first_audio_ns: Some(t0_base + 3_700_000_000), // 250ms TTS -> 1700ms V2V!
            interrupted: true,
            false_interruption: true,
            overlap_ms: 1600,
            spoken_text: "Sure, I can help".into(),
            generated_text: "Sure, I can help you cancel that subscription immediately and process a full prorated refund to your card.".into(),
            clipping_samples: 12,
            ..VoiceTurn::default()
        };
        t2.normalize_latencies();
        assert!((t2.vad_eou_ms - 350.0).abs() < 1.0);
        assert!((t2.llm_ttft_ms - 900.0).abs() < 1.0);
        assert!((t2.v2v_latency_ms - 1700.0).abs() < 1.0);
        assert!(t2.unspoken_tail_chars() > 70);

        let diag = analyze_voice_session("call_001", Some(&sess), &[t1, t2]);
        assert_eq!(diag.primary_bottleneck, "LLM_TTFT");
        assert!(diag.p95_v2v_ms >= 1700.0);
        assert!(diag.anomalies.iter().any(|a| a.starts_with("HIGH_V2V_LATENCY")));
        assert!(diag.anomalies.iter().any(|a| a.starts_with("DEAD_AIR_DETECTED")));
        assert!(diag.anomalies.iter().any(|a| a.starts_with("UNSPOKEN_CONTEXT_DESYNC")));
        assert!(diag.anomalies.iter().any(|a| a.starts_with("LOW_MOS")));
        assert!(diag.anomalies.iter().any(|a| a.starts_with("HIGH_PACKET_LOSS")));
    }
}
