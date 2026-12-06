//! Live Zero-Downtime Online Shard Splitting & Automated Background Rebalancing.
//!
//! Implements a Spanner / CockroachDB / TiKV-style 4-phase atomic cutover protocol:
//! 1. **PREPARING (Dual-Write):** Coordinator computes `target_ring` with the new shard and enables
//!    synchronous dual-writes for every migrating key so zero in-flight writes are ever lost.
//! 2. **BACKFILLING (Streaming Transfer):** Streams hydrated spans belonging to migrating keys from
//!    existing source shards (`/api/v1/internal/shard/export`) into the target shard in bounded
//!    idempotent batches while live reads & writes keep flowing at 100% availability.
//! 3. **VERIFYING (Flush & Integrity Check):** Flushes target shard WAL/segments and verifies exact
//!    migrated span/trace counts.
//! 4. **COMMITTED (Atomic Cutover + Source Prune):** Atomically flips Coordinator's `ConsistentHashRing`
//!    (and proposes `RegisterShard` to Raft when attached), disables dual-write, and prunes migrated
//!    traces from old source shards so distributed `COUNT(*)` / `SUM(...)` stays 100% exact!

use std::collections::BTreeMap;

use crate::cluster::sharding::ConsistentHashRing;
use crate::codec::json::JsonValue;
use crate::model::ids::now_unix_nanos;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebalancePhase {
    Preparing,
    Backfilling,
    Verifying,
    Committed,
    Aborted(String),
}

impl RebalancePhase {
    pub fn as_str(&self) -> &str {
        match self {
            RebalancePhase::Preparing => "PREPARING",
            RebalancePhase::Backfilling => "BACKFILLING",
            RebalancePhase::Verifying => "VERIFYING",
            RebalancePhase::Committed => "COMMITTED",
            RebalancePhase::Aborted(_) => "ABORTED",
        }
    }
}

/// Active or most recently completed live online shard migration state on a Coordinator.
#[derive(Debug, Clone)]
pub struct ActiveMigration {
    pub migration_id: String,
    pub new_shard_id: u32,
    pub new_endpoints: Vec<String>,
    pub target_ring: ConsistentHashRing,
    pub dual_write_active: bool,
    pub phase: RebalancePhase,
    pub spans_migrated: u64,
    pub traces_migrated: u64,
    pub source_traces_pruned: u64,
    pub started_ns: u64,
    pub completed_ns: Option<u64>,
}

impl ActiveMigration {
    pub fn new(
        new_shard_id: u32,
        new_endpoints: Vec<String>,
        target_ring: ConsistentHashRing,
    ) -> Self {
        let now = now_unix_nanos();
        Self {
            migration_id: format!("rebal-{new_shard_id}-{now}"),
            new_shard_id,
            new_endpoints,
            target_ring,
            dual_write_active: true,
            phase: RebalancePhase::Preparing,
            spans_migrated: 0,
            traces_migrated: 0,
            source_traces_pruned: 0,
            started_ns: now,
            completed_ns: None,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "migration_id".into(),
            JsonValue::String(self.migration_id.clone()),
        );
        m.insert("new_shard_id".into(), JsonValue::Int(self.new_shard_id as i64));
        m.insert(
            "new_endpoints".into(),
            JsonValue::Array(
                self.new_endpoints
                    .iter()
                    .map(|e| JsonValue::String(e.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "dual_write_active".into(),
            JsonValue::Bool(self.dual_write_active),
        );
        m.insert("phase".into(), JsonValue::String(self.phase.as_str().into()));
        if let RebalancePhase::Aborted(ref reason) = self.phase {
            m.insert("error".into(), JsonValue::String(reason.clone()));
        }
        m.insert(
            "spans_migrated".into(),
            JsonValue::Int(self.spans_migrated as i64),
        );
        m.insert(
            "traces_migrated".into(),
            JsonValue::Int(self.traces_migrated as i64),
        );
        m.insert(
            "source_traces_pruned".into(),
            JsonValue::Int(self.source_traces_pruned as i64),
        );
        m.insert(
            "new_shard_count".into(),
            JsonValue::Int(self.target_ring.shard_count() as i64),
        );
        m.insert("started_ns".into(), JsonValue::Int(self.started_ns as i64));
        if let Some(done) = self.completed_ns {
            m.insert("completed_ns".into(), JsonValue::Int(done as i64));
            m.insert(
                "elapsed_ms".into(),
                JsonValue::Float(done.saturating_sub(self.started_ns) as f64 / 1e6),
            );
        }
        JsonValue::Object(m)
    }
}
