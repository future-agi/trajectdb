//! Consistent-Hash Sharding Ring with BLAKE3 Virtual Nodes & Replication Placement.
//!
//! Deterministically routes traces, users, conversations, and robotics episodes across
//! N shards with configurable replication factor and minimal key migration on cluster scaling.

use std::collections::{BTreeMap, HashSet};

use crate::codec::json::JsonValue;
use crate::crypto::blake3;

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
}
