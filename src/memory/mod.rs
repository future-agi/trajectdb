//! Bi-Temporal 4-Tier Cognitive Agent Memory & Knowledge Graph Engine.
//!
//! Combines Working / Episodic / Semantic / Procedural / WorldModel memory tiers with
//! Zep/Graphiti-style bi-temporal validity (`valid_from_ns`, `valid_until_ns`, `recorded_ns`,
//! `superseded_by`) and typed entity-relation edges linked directly to telemetry provenance.

use std::collections::BTreeMap;

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};
use crate::storage::vector::{cosine_similarity, embed_text_sketch, DEFAULT_SKETCH_DIM};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MemoryTier {
    Working = 0,
    Episodic = 1,
    Semantic = 2,
    Procedural = 3,
    WorldModel = 4,
    Skill = 5,
}

impl MemoryTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            MemoryTier::Working => "WORKING",
            MemoryTier::Episodic => "EPISODIC",
            MemoryTier::Semantic => "SEMANTIC",
            MemoryTier::Procedural => "PROCEDURAL",
            MemoryTier::WorldModel => "WORLD_MODEL",
            MemoryTier::Skill => "SKILL",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "WORKING" => MemoryTier::Working,
            "EPISODIC" => MemoryTier::Episodic,
            "SEMANTIC" => MemoryTier::Semantic,
            "PROCEDURAL" => MemoryTier::Procedural,
            "WORLD_MODEL" | "WORLD" => MemoryTier::WorldModel,
            "SKILL" => MemoryTier::Skill,
            _ => MemoryTier::Semantic,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MemoryEdge {
    pub subject: String,
    pub predicate: String,
    pub object: String,
}

impl MemoryEdge {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("subject".into(), JsonValue::String(self.subject.clone()));
        m.insert("predicate".into(), JsonValue::String(self.predicate.clone()));
        m.insert("object".into(), JsonValue::String(self.object.clone()));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Option<Self> {
        Some(Self {
            subject: v.get("subject")?.as_str()?.to_string(),
            predicate: v.get("predicate")?.as_str()?.to_string(),
            object: v.get("object")?.as_str()?.to_string(),
        })
    }
}

/// Bi-temporal cognitive memory record with full provenance back to the originating trace/span.
#[derive(Debug, Clone, PartialEq)]
pub struct MemoryRecord {
    pub memory_id: String,
    pub tier: MemoryTier,
    pub agent_name: String,
    pub user_id: String,
    pub conversation_id: String,
    pub content: String,
    pub edges: Vec<MemoryEdge>,
    pub confidence: f64,
    pub salience: f64,
    /// Valid time window in the real world (bi-temporal axis 1).
    pub valid_from_ns: u64,
    pub valid_until_ns: Option<u64>,
    /// Transaction/ingestion time (bi-temporal axis 2).
    pub recorded_ns: u64,
    pub superseded_by: Option<String>,
    /// Telemetry provenance.
    pub source_trace_id: Option<TraceId>,
    pub source_span_id: Option<SpanId>,
    pub tags: Vec<String>,
    pub attributes: BTreeMap<String, JsonValue>,
}

impl MemoryRecord {
    /// True if this memory was believed valid at wall-clock timestamp `as_of_ns`.
    pub fn is_valid_at(&self, as_of_ns: u64) -> bool {
        if as_of_ns < self.valid_from_ns {
            return false;
        }
        if let Some(until) = self.valid_until_ns
            && as_of_ns >= until {
                return false;
            }
        true
    }

    pub fn is_active(&self) -> bool {
        self.valid_until_ns.is_none() && self.superseded_by.is_none()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("memory_id".into(), JsonValue::String(self.memory_id.clone()));
        m.insert("tier".into(), JsonValue::String(self.tier.as_str().into()));
        m.insert("agent_name".into(), JsonValue::String(self.agent_name.clone()));
        m.insert("user_id".into(), JsonValue::String(self.user_id.clone()));
        m.insert("conversation_id".into(), JsonValue::String(self.conversation_id.clone()));
        m.insert("content".into(), JsonValue::String(self.content.clone()));
        m.insert(
            "edges".into(),
            JsonValue::Array(self.edges.iter().map(|e| e.to_json()).collect()),
        );
        m.insert("confidence".into(), JsonValue::Float(self.confidence));
        m.insert("salience".into(), JsonValue::Float(self.salience));
        m.insert("valid_from_ns".into(), JsonValue::Int(self.valid_from_ns as i64));
        if let Some(u) = self.valid_until_ns {
            m.insert("valid_until_ns".into(), JsonValue::Int(u as i64));
        }
        m.insert("recorded_ns".into(), JsonValue::Int(self.recorded_ns as i64));
        if let Some(s) = &self.superseded_by {
            m.insert("superseded_by".into(), JsonValue::String(s.clone()));
        }
        if let Some(t) = self.source_trace_id {
            m.insert("source_trace_id".into(), JsonValue::String(t.to_hex()));
        }
        if let Some(s) = self.source_span_id {
            m.insert("source_span_id".into(), JsonValue::String(s.to_hex()));
        }
        if !self.tags.is_empty() {
            m.insert(
                "tags".into(),
                JsonValue::Array(self.tags.iter().map(|t| JsonValue::String(t.clone())).collect()),
            );
        }
        if !self.attributes.is_empty() {
            m.insert("attributes".into(), JsonValue::Object(self.attributes.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let now = now_unix_nanos();
        let memory_id = v
            .get("memory_id")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("mem_{}", SpanId::new_random().to_hex()));
        let content = v
            .get("content")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("memory missing content".into()))?
            .to_string();
        let source_trace_id = match v.get("source_trace_id").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => Some(TraceId::parse_flexible(s)?),
            _ => None,
        };
        let source_span_id = match v.get("source_span_id").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => Some(SpanId::parse_flexible(s)?),
            _ => None,
        };
        Ok(Self {
            memory_id,
            tier: v
                .get("tier")
                .and_then(|x| x.as_str())
                .map(MemoryTier::from_str_loose)
                .unwrap_or(MemoryTier::Semantic),
            agent_name: v.get("agent_name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            user_id: v.get("user_id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            conversation_id: v.get("conversation_id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            content,
            edges: v
                .get("edges")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(MemoryEdge::from_json).collect())
                .unwrap_or_default(),
            confidence: v.get("confidence").and_then(|x| x.as_f64()).unwrap_or(1.0),
            salience: v.get("salience").and_then(|x| x.as_f64()).unwrap_or(1.0),
            valid_from_ns: v.get("valid_from_ns").and_then(|x| x.as_u64()).unwrap_or(now),
            valid_until_ns: v.get("valid_until_ns").and_then(|x| x.as_u64()),
            recorded_ns: v.get("recorded_ns").and_then(|x| x.as_u64()).unwrap_or(now),
            superseded_by: v
                .get("superseded_by")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            source_trace_id,
            source_span_id,
            tags: v
                .get("tags")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default(),
            attributes: v
                .get("attributes")
                .and_then(|x| x.as_object())
                .cloned()
                .unwrap_or_default(),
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

/// Semantic + bi-temporal memory recall ranked by cosine similarity * salience * confidence.
pub fn recall_memories(
    all: &[MemoryRecord],
    query: &str,
    user_id: Option<&str>,
    as_of_ns: Option<u64>,
    limit: usize,
) -> Vec<(f64, MemoryRecord)> {
    let q_emb = embed_text_sketch(query, DEFAULT_SKETCH_DIM);
    let mut scored = Vec::new();
    for m in all {
        if let Some(uid) = user_id
            && !uid.is_empty() && m.user_id != uid {
                continue;
            }
        if let Some(ts) = as_of_ns {
            if !m.is_valid_at(ts) {
                continue;
            }
        } else if !m.is_active() {
            continue;
        }
        let mut text = m.content.clone();
        for e in &m.edges {
            text.push(' ');
            text.push_str(&e.subject);
            text.push(' ');
            text.push_str(&e.predicate);
            text.push(' ');
            text.push_str(&e.object);
        }
        let emb = embed_text_sketch(&text, DEFAULT_SKETCH_DIM);
        let sim = cosine_similarity(&q_emb, &emb) as f64;
        let rank = (sim + 0.05) * m.confidence.clamp(0.1, 1.0) * m.salience.clamp(0.1, 2.0);
        scored.push((rank, m.clone()));
    }
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    scored.truncate(limit);
    scored
}
