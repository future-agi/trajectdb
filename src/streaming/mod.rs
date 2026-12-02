//! Real-Time Streaming, Change Data Capture (CDC), Postgres `LISTEN`/`NOTIFY` Event Bus,
//! Declarative Alert Triggers, and Live Primary->Follower WAL Replication Records.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;

/// One published real-time CDC / `NOTIFY` event.
#[derive(Debug, Clone)]
pub struct StreamEvent {
    pub seq_id: u64,
    pub timestamp_ns: u64,
    pub channel: String,
    pub payload: String,
}

impl StreamEvent {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("seq_id".into(), JsonValue::Int(self.seq_id as i64));
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns as i64));
        m.insert("channel".into(), JsonValue::String(self.channel.clone()));
        m.insert("payload".into(), JsonValue::String(self.payload.clone()));
        JsonValue::Object(m)
    }
}

/// Declarative database trigger firing a `NOTIFY` event when matching telemetry arrives.
#[derive(Debug, Clone)]
pub struct TriggerDef {
    pub trigger_name: String,
    pub table_name: String,
    pub field_name: String,
    pub expected_value: String,
    pub notify_channel: String,
    pub created_ns: u64,
}

impl TriggerDef {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "trigger_name".into(),
            JsonValue::String(self.trigger_name.clone()),
        );
        m.insert("table_name".into(), JsonValue::String(self.table_name.clone()));
        m.insert("field_name".into(), JsonValue::String(self.field_name.clone()));
        m.insert(
            "expected_value".into(),
            JsonValue::String(self.expected_value.clone()),
        );
        m.insert(
            "notify_channel".into(),
            JsonValue::String(self.notify_channel.clone()),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            trigger_name: v
                .get("trigger_name")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::InvalidArgument("trigger missing trigger_name".into()))?
                .to_string(),
            table_name: v
                .get("table_name")
                .and_then(|x| x.as_str())
                .unwrap_or("spans")
                .to_ascii_lowercase(),
            field_name: v
                .get("field_name")
                .and_then(|x| x.as_str())
                .unwrap_or("status")
                .to_string(),
            expected_value: v
                .get("expected_value")
                .and_then(|x| x.as_str())
                .unwrap_or("ERROR")
                .to_string(),
            notify_channel: v
                .get("notify_channel")
                .and_then(|x| x.as_str())
                .unwrap_or("alerts")
                .to_string(),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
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

/// Bounded in-memory Change Data Capture (CDC) & `LISTEN`/`NOTIFY` ring broker.
pub struct EventBus {
    inner: Mutex<(u64, VecDeque<StreamEvent>)>,
    capacity: usize,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new((0, VecDeque::with_capacity(capacity.min(4096)))),
            capacity: capacity.max(64),
        }
    }

    pub fn publish(&self, channel: &str, payload: String) -> StreamEvent {
        let mut guard = self.inner.lock().unwrap();
        guard.0 += 1;
        let evt = StreamEvent {
            seq_id: guard.0,
            timestamp_ns: now_unix_nanos(),
            channel: channel.to_string(),
            payload,
        };
        if guard.1.len() >= self.capacity {
            guard.1.pop_front();
        }
        guard.1.push_back(evt.clone());
        evt
    }

    pub fn poll(&self, channel: Option<&str>, since_seq: u64, limit: usize) -> Vec<StreamEvent> {
        let guard = self.inner.lock().unwrap();
        guard
            .1
            .iter()
            .filter(|e| e.seq_id > since_seq)
            .filter(|e| channel.is_none_or(|ch| ch == "*" || e.channel == ch))
            .take(limit.clamp(1, 1000))
            .cloned()
            .collect()
    }
}
