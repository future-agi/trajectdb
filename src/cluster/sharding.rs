//! Consistent-Hash Sharding Ring with BLAKE3 Virtual Nodes & Replication Placement.
//!
//! Deterministically routes traces, users, conversations, and robotics episodes across
//! N shards with configurable replication factor and minimal key migration on cluster scaling.

use std::collections::{BTreeMap, HashSet};

use crate::codec::json::JsonValue;
use crate::crypto::blake3;
use crate::model::ids::TraceId;

/// Canonical virtual-node count per shard used by Coordinator, Multi-Raft, and bulk-convert
/// so offline bulk-converted shard layouts match live Coordinator trace routing 100% identically.
pub const DEFAULT_VNODES_PER_SHARD: u32 = 128;

/// Canonicalize a shard routing key (`trace_id` / `id` / `project_id` / `user_id`):
/// dashed UUIDs and 32-char hex strings normalize to the exact same lowercase 32-hex key
/// so `WHERE trace_id = '<dashed-uuid>'` and `WHERE trace_id = '<32-hex>'` ALWAYS hit the same shard.
pub fn canonical_shard_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(tid) = TraceId::parse_flexible(trimmed) {
        tid.to_hex()
    } else {
        trimmed.to_string()
    }
}

/// Choose the skew-proof partition key for a span:
/// - Routes by canonicalized non-zero `trace_id` when present (spreading mega-elephant customers
///   evenly across all N shards while co-locating every span of a trace on 1 shard!).
/// - Falls back to canonicalized `project_id` when `trace_id` is absent or all-zeros.
pub fn span_partition_key(trace_id: Option<&str>, project_id: Option<&str>) -> Option<String> {
    if let Some(raw_tid) = trace_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(tid) = TraceId::parse_flexible(raw_tid) {
            if tid != TraceId::ZERO {
                return Some(tid.to_hex());
            }
        } else {
            return Some(raw_tid.to_string());
        }
    }
    project_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(canonical_shard_key)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardGroup {
    pub shard_id: u32,
    /// Replica endpoints in priority order (leader first, followers after).
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ConsistentHashRing {
    vnodes_per_shard: u32,
    ring: BTreeMap<u64, u32>,
    shards: BTreeMap<u32, ShardGroup>,
}

impl ConsistentHashRing {
    pub fn new(vnodes_per_shard: u32) -> Self {
        Self {
            vnodes_per_shard: vnodes_per_shard.clamp(16, 1024),
            ring: BTreeMap::new(),
            shards: BTreeMap::new(),
        }
    }

    /// Build a deterministic `num_shards`-shard ring (`shard_id = 0..num_shards`) using
    /// [`DEFAULT_VNODES_PER_SHARD`] so offline tools (`bulk-convert`) compute the exact same
    /// shard placement as a live Coordinator cluster.
    pub fn for_shard_count(num_shards: u32) -> Self {
        let mut ring = Self::new(DEFAULT_VNODES_PER_SHARD);
        for sid in 0..num_shards {
            ring.add_shard(sid, vec![format!("shard://{sid}")]);
        }
        ring
    }

    /// Route a span to its owning shard by `trace_id` (falling back to `project_id`).
    pub fn route_span(
        &self,
        trace_id: Option<&str>,
        project_id: Option<&str>,
    ) -> Option<&ShardGroup> {
        let key = span_partition_key(trace_id, project_id)?;
        self.route(&key)
    }

    pub fn add_shard(&mut self, shard_id: u32, endpoints: Vec<String>) {
        // Remove any prior ring entries for `shard_id` before re-inserting so updates are idempotent!
        if self.shards.contains_key(&shard_id) {
            self.ring.retain(|_, &mut sid| sid != shard_id);
        }
        self.shards.insert(
            shard_id,
            ShardGroup {
                shard_id,
                endpoints,
            },
        );
        for v in 0..self.vnodes_per_shard {
            let token = hash_u64(format!("shard:{shard_id}:vnode:{v}").as_bytes());
            self.ring.insert(token, shard_id);
        }
    }

    pub fn remove_shard(&mut self, shard_id: u32) {
        self.shards.remove(&shard_id);
        self.ring.retain(|_, &mut sid| sid != shard_id);
    }

    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    pub fn all_shards(&self) -> Vec<&ShardGroup> {
        self.shards.values().collect()
    }

    /// Route a partition key (e.g. `trace_id`, `user_id`, or `conversation_id`) to its owning shard.
    pub fn route(&self, partition_key: &str) -> Option<&ShardGroup> {
        if self.ring.is_empty() {
            return None;
        }
        let h = hash_u64(partition_key.as_bytes());
        let shard_id = self
            .ring
            .range(h..)
            .next()
            .or_else(|| self.ring.iter().next())
            .map(|(_, &sid)| sid)?;
        self.shards.get(&shard_id)
    }

    /// Return `replication_factor` distinct shards clockwise around the ring for cross-shard replication.
    pub fn route_replicas(&self, partition_key: &str, rf: usize) -> Vec<&ShardGroup> {
        if self.ring.is_empty() || rf == 0 {
            return Vec::new();
        }
        let want = rf.min(self.shards.len());
        let h = hash_u64(partition_key.as_bytes());
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(want);

        for (_, &sid) in self.ring.range(h..).chain(self.ring.iter()) {
            if seen.insert(sid)
                && let Some(sg) = self.shards.get(&sid) {
                    out.push(sg);
                    if out.len() >= want {
                        break;
                    }
                }
        }
        out
    }

    /// Estimate key migration fraction if a new shard were added (validates consistent hashing balance).
    pub fn simulate_migration_fraction(&self, sample_keys: &[String], new_shard_id: u32) -> f64 {
        if sample_keys.is_empty() {
            return 0.0;
        }
        let mut expanded = self.clone();
        expanded.add_shard(new_shard_id, vec!["http://new-shard:4318".into()]);
        let moved = sample_keys
            .iter()
            .filter(|k| {
                self.route(k).map(|s| s.shard_id) != expanded.route(k).map(|s| s.shard_id)
            })
            .count();
        (moved as f64) / (sample_keys.len() as f64)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("shard_count".into(), JsonValue::Int(self.shards.len() as i64));
        m.insert("vnodes_per_shard".into(), JsonValue::Int(self.vnodes_per_shard as i64));
        m.insert("total_ring_tokens".into(), JsonValue::Int(self.ring.len() as i64));
        m.insert(
            "shards".into(),
            JsonValue::Array(
                self.shards
                    .values()
                    .map(|sg| {
                        let mut sm = BTreeMap::new();
                        sm.insert("shard_id".into(), JsonValue::Int(sg.shard_id as i64));
                        sm.insert(
                            "endpoints".into(),
                            JsonValue::Array(
                                sg.endpoints
                                    .iter()
                                    .map(|e| JsonValue::String(e.clone()))
                                    .collect(),
                            ),
                        );
                        JsonValue::Object(sm)
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

fn hash_u64(data: &[u8]) -> u64 {
    let h = blake3::hash(data);
    u64::from_le_bytes(h[0..8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_consistent_hash_balance_and_minimal_migration() {
        let mut ring = ConsistentHashRing::new(128);
        ring.add_shard(0, vec!["http://127.0.0.1:5001".into()]);
        ring.add_shard(1, vec!["http://127.0.0.1:5002".into()]);
        ring.add_shard(2, vec!["http://127.0.0.1:5003".into()]);

        let keys: Vec<String> = (0..3000).map(|i| format!("trace_{i:06}")).collect();
        let mut counts = [0usize; 3];
        for k in &keys {
            let sid = ring.route(k).unwrap().shard_id as usize;
            counts[sid] += 1;
        }
        for c in counts {
            assert!((700..=1300).contains(&c), "skewed shard balance: {counts:?}");
        }

        // Adding a 4th shard should move roughly ~25% of keys (not 75% like modulo hashing!)
        let mig = ring.simulate_migration_fraction(&keys, 3);
        assert!((0.15..=0.35).contains(&mig), "unexpected migration fraction {mig}");
    }

    #[test]
    fn test_trace_keyed_skew_proof_routing_and_uuid_parity() {
        let ring = ConsistentHashRing::for_shard_count(4);

        // Dashed UUID and canonical 32-hex MUST hit the exact same shard!
        let dashed = "550e8400-e29b-41d4-a716-446655440000";
        let canon = "550e8400e29b41d4a716446655440000";
        assert_eq!(canonical_shard_key(dashed), canon);
        assert_eq!(
            ring.route_span(Some(dashed), Some("proj_elephant")).map(|s| s.shard_id),
            ring.route_span(Some(canon), Some("proj_elephant")).map(|s| s.shard_id)
        );

        // Missing or zero trace_id falls back cleanly to project_id!
        let proj_shard = ring
            .route_span(None, Some("proj_fallback"))
            .expect("project fallback shard")
            .shard_id;
        assert_eq!(
            ring.route_span(Some("00000000-0000-0000-0000-000000000000"), Some("proj_fallback"))
                .map(|s| s.shard_id),
            Some(proj_shard)
        );

        // Mega-elephant customer with 4,000 traces spreads evenly (~25% each) across all 4 shards!
        let mut counts = [0usize; 4];
        for i in 0..4000u32 {
            let tid = format!("{i:032x}");
            let sid = ring
                .route_span(Some(&tid), Some("proj_elephant_001"))
                .expect("shard")
                .shard_id as usize;
            counts[sid] += 1;
        }
        for (sid, &c) in counts.iter().enumerate() {
            assert!(
                (750..=1250).contains(&c),
                "elephant project skewed on shard {sid}: {counts:?}"
            );
        }
    }
}
