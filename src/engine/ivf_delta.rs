//! Live span vectors that the attached IVF (`.tivf`) index cannot return.
//!
//! An admin-built `.tivf` holds one vector per span ID. A last-write-wins update masks the
//! indexed (old) vector, and compaction can later drop it from the file, so the span's new
//! vector is missing from IVF results until the next build. The new vector is in the in-memory
//! HNSW index, so the IVF search APIs score these IDs exactly from there and merge them in, the
//! way a segment-based vector store searches its growing segment by brute force.
//!
//! An ID is kept while HNSW holds a full-precision vector for it, or while a dimension-mismatched
//! explicit vector is held in the sidecar map. Deletes remove spans from HNSW and both delta stores,
//! so a deleted span is never returned through them. That includes a span whose ID a linked voice
//! turn, media asset or computer action still names: HNSW can keep that record's vector under the
//! ID, so the delete paths drop the ID here themselves (`forget`, `forget_erased`). The set and
//! sidecar are held in memory and filled as updates with an explicit embedding are indexed while
//! an IVF index is attached. On reopen and remote re-attach, excluded span IDs whose current live
//! LWW winner in local storage still carries a matching-dimension explicit embedding are restored
//! into the delta (up to `MAX_IVF_DELTA_IDS`), so updated vectors stay searchable until the next
//! IVF build while deleted spans are never restored.
//!
//! Scoring is bounded per search: at most `MAX_IVF_DELTA_IDS` distances, with the query
//! prepared once and no allocation per ID, keeping only the best `limit` hits.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};

use super::pack_ivf_id;
use crate::model::ids::{SpanId, TraceId};
use crate::storage::ivf_vector::IvfVectorIndex;
use crate::storage::vector::{HnswIndex, VectorHit};

/// Most IDs kept. Updates past it stay out of IVF results until the next `.tivf` build.
pub(super) const MAX_IVF_DELTA_IDS: usize = 50_000;

#[cfg(test)]
thread_local! {
    static TEST_MAX_IVF_DELTA_IDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Active IVF delta cap (`MAX_IVF_DELTA_IDS` in production; overridable on the current test thread
/// via [`IvfDeltaCapTestGuard`]).
#[inline]
pub(super) fn max_ivf_delta_ids() -> usize {
    #[cfg(test)]
    {
        let ov = TEST_MAX_IVF_DELTA_IDS.with(|c| c.get());
        if ov > 0 {
            return ov;
        }
    }
    MAX_IVF_DELTA_IDS
}

#[cfg(test)]
pub(crate) struct IvfDeltaCapTestGuard {
    prev: usize,
}

#[cfg(test)]
impl IvfDeltaCapTestGuard {
    pub(crate) fn set(limit: usize) -> Self {
        assert!(limit > 0, "IVF delta test cap must be > 0");
        let prev = TEST_MAX_IVF_DELTA_IDS.with(|c| c.replace(limit));
        Self { prev }
    }
}

#[cfg(test)]
impl Drop for IvfDeltaCapTestGuard {
    fn drop(&mut self) {
        TEST_MAX_IVF_DELTA_IDS.with(|c| c.set(self.prev));
    }
}

/// Span attribute keys checked when pre-filtering IVF delta entries by `tenant_id`.
pub(super) const TENANT_ATTR_KEYS: [&str; 5] = [
    "project_id",
    "org_id",
    "workspace_id",
    "customer_id",
    "tenant_id",
];

pub(super) fn unpack(id: &[u8; 24]) -> (TraceId, SpanId) {
    let mut trace = [0u8; 16];
    trace.copy_from_slice(&id[..16]);
    let mut span = [0u8; 8];
    span.copy_from_slice(&id[16..]);
    (TraceId(trace), SpanId(span))
}

/// Fixed-size set of hashed tenant tags stored per delta entry (`<= 5` hashes, 48 bytes inline,
/// zero heap allocation). Matches the `.tivf` base-list `tenant_hash_u64` filter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DeltaTenantHashes {
    hashes: [u64; TENANT_ATTR_KEYS.len()],
    len: u8,
}

impl DeltaTenantHashes {
    pub(crate) fn from_span(sp: &crate::model::span::Span) -> Self {
        let mut tags = Self::default();
        for key in TENANT_ATTR_KEYS {
            if let Some(val) = sp.attributes.get(key).and_then(|v| v.as_str()) {
                tags.push_str(val);
            }
        }
        tags
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn push_str(&mut self, value: &str) {
        if value.is_empty() || (self.len as usize) >= self.hashes.len() {
            return;
        }
        let h = crate::storage::ivf_vector::tenant_hash_u64(value);
        if self.hashes[..self.len as usize].contains(&h) {
            return;
        }
        self.hashes[self.len as usize] = h;
        self.len += 1;
    }

    #[inline]
    pub(crate) fn contains_hash(&self, h: u64) -> bool {
        self.hashes[..self.len as usize].contains(&h)
    }

    pub(crate) fn as_slice(&self) -> &[u64] {
        &self.hashes[..self.len as usize]
    }

    pub(crate) fn from_hashes(raw: &[u64]) -> Self {
        let mut out = Self::default();
        let n = raw.len().min(out.hashes.len());
        out.hashes[..n].copy_from_slice(&raw[..n]);
        out.len = n as u8;
        out
    }
}

/// Record `(trace_id, span_id)` in `delta` when the live update belongs to an attached or
/// persisted remote IVF index of width `target_dim`. Returns `true` if the cap was exceeded and
/// the entry could not be inserted (signaling that the IVF index should fall back to exact /
/// partition scoring until rebuilt).
pub(super) fn note_indexed_for_dim(
    delta: &mut HashSet<[u8; 24]>,
    delta_tenants: &mut HashMap<[u8; 24], DeltaTenantHashes>,
    target_dim: usize,
    trace_id: TraceId,
    span_id: SpanId,
    vector_len: usize,
    tenant_tags: DeltaTenantHashes,
) -> bool {
    if target_dim != vector_len {
        return false;
    }
    let id = pack_ivf_id(trace_id, span_id);
    if delta.contains(&id) || delta.len() < MAX_IVF_DELTA_IDS {
        delta.insert(id);
        if tenant_tags.is_empty() {
            delta_tenants.remove(&id);
        } else {
            delta_tenants.insert(id, tenant_tags);
        }
        false
    } else {
        true
    }
}

/// Record `(trace_id, span_id)` after its explicit embedding was indexed, when the attached IVF
/// index masks that ID (the indexed vector is an older version).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn note_indexed(
    delta: &mut HashSet<[u8; 24]>,
    delta_vectors: &mut HashMap<[u8; 24], Vec<f32>>,
    delta_tenants: &mut HashMap<[u8; 24], DeltaTenantHashes>,
    ivf: Option<&IvfVectorIndex>,
    hnsw_dim: usize,
    trace_id: TraceId,
    span_id: SpanId,
    vector: &[f32],
    tenant_tags: DeltaTenantHashes,
) {
    if let Some(ivf) = ivf
        && ivf.dim() == vector.len()
        && ivf.is_deleted(trace_id, span_id)
    {
        let id = pack_ivf_id(trace_id, span_id);
        // The cap limits new IDs, not updates to an ID already being tracked. In particular, a
        // dimension-mismatched sidecar vector and tenant hashes must continue to follow the span's
        // latest update after the delta reaches its cap.
        if delta.contains(&id) || delta.len() < MAX_IVF_DELTA_IDS {
            delta.insert(id);
            // HNSW cannot hold an explicit vector whose dimension differs from its configured
            // dimension. Keep the current vector beside the delta in that case so IVF search still
            // scores it without changing HNSW's dimension or its persisted format.
            if ivf.dim() != hnsw_dim {
                delta_vectors.insert(id, vector.to_vec());
            } else {
                delta_vectors.remove(&id);
            }
            if tenant_tags.is_empty() {
                delta_tenants.remove(&id);
            } else {
                delta_tenants.insert(id, tenant_tags);
            }
        }
    }
}

/// Drop tenant hashes for any ID no longer present in `delta`.
pub(super) fn prune_tenants(
    delta_tenants: &mut HashMap<[u8; 24], DeltaTenantHashes>,
    delta: &HashSet<[u8; 24]>,
) {
    delta_tenants.retain(|id, _| delta.contains(id));
}

/// Drop IDs whose vector left HNSW (a delete, or the first half of an update).
#[cfg(test)]
pub(super) fn forget(delta: &mut HashSet<[u8; 24]>, ids: &[(TraceId, SpanId)]) {
    if delta.is_empty() {
        return;
    }
    for &(trace_id, span_id) in ids {
        delta.remove(&pack_ivf_id(trace_id, span_id));
    }
}

/// Drop the IDs a delete, purge or expiry erased: the packed `ids` and every ID of the erased
/// `traces`. Called before `retain`, which sees only whether HNSW still holds a vector under an
/// ID; a linked record of an erased span can keep one there.
pub(super) fn forget_erased(
    delta: &mut HashSet<[u8; 24]>,
    ids: &HashSet<[u8; 24]>,
    traces: &HashSet<TraceId>,
) {
    if delta.is_empty() || (ids.is_empty() && traces.is_empty()) {
        return;
    }
    delta.retain(|id| !ids.contains(id) && !traces.contains(&unpack(id).0));
}

/// Drop excluded IDs and traces from both delta stores before retaining them against a new IVF
/// index. The sidecar needs the same filtering as `delta`: HNSW can still hold a linked record's
/// vector under an erased span ID, and `retain_with_vectors` cannot distinguish that vector from a
/// live update on its own.
#[cfg(test)]
pub(super) fn forget_excluded_with_vectors(
    delta: &mut HashSet<[u8; 24]>,
    delta_vectors: &mut HashMap<[u8; 24], Vec<f32>>,
    ids: &HashSet<[u8; 24]>,
    traces: &HashSet<TraceId>,
) {
    forget_erased(delta, ids, traces);
    delta_vectors.retain(|id, _| delta.contains(id));
}

/// The IDs of `delta` to keep once `hnsw` and the attached IVF index (`ivf`) replace the
/// previous ones: those HNSW still holds a full-precision vector for, when an IVF index of
/// HNSW's dimension is attached. With `masked_only`, also only those `ivf` masks (a freshly
/// built index holds current vectors for every ID it does not mask).
/// Retain delta IDs that still have a full-precision vector in the primary HNSW or the
/// matching per-dimension HNSW partition for `target_dim`. When `masked_only` is true and an
/// IVF index is attached, keep only IDs the IVF index masks.
pub(super) fn retain_with_partitions(
    delta: HashSet<[u8; 24]>,
    ivf: Option<&IvfVectorIndex>,
    target_dim: Option<usize>,
    hnsw: &HnswIndex,
    partitions: &BTreeMap<usize, HnswIndex>,
    masked_only: bool,
) -> HashSet<[u8; 24]> {
    let dim = match ivf {
        Some(index) => index.dim(),
        None => match target_dim {
            Some(d) => d,
            None => return HashSet::new(),
        },
    };
    let part = if dim == hnsw.dim() {
        Some(hnsw)
    } else {
        partitions.get(&dim)
    };
    let Some(part) = part else {
        return HashSet::new();
    };
    delta
        .into_iter()
        .filter(|id| {
            let (trace_id, span_id) = unpack(id);
            part.get_exact_vector_for_span(trace_id, span_id).is_some()
                && (!masked_only || ivf.is_none_or(|index| index.is_deleted(trace_id, span_id)))
        })
        .collect()
}

/// Drop erased IDs and traces, then retain delta IDs backed by the primary HNSW or matching
/// per-dimension HNSW partition.
#[allow(clippy::too_many_arguments)]
pub(super) fn retain_after_rebuild_with_partitions(
    mut delta: HashSet<[u8; 24]>,
    explicit_excluded_ids: &HashSet<[u8; 24]>,
    excluded_traces: &HashSet<TraceId>,
    ivf: Option<&IvfVectorIndex>,
    target_dim: Option<usize>,
    hnsw: &HnswIndex,
    partitions: &BTreeMap<usize, HnswIndex>,
    masked_only: bool,
) -> HashSet<[u8; 24]> {
    forget_erased(&mut delta, explicit_excluded_ids, excluded_traces);
    retain_with_partitions(delta, ivf, target_dim, hnsw, partitions, masked_only)
}

#[cfg(test)]
pub(super) fn retain(
    delta: HashSet<[u8; 24]>,
    ivf: Option<&IvfVectorIndex>,
    hnsw: &HnswIndex,
    masked_only: bool,
) -> HashSet<[u8; 24]> {
    let Some(ivf) = ivf else {
        return HashSet::new();
    };
    if ivf.dim() != hnsw.dim() {
        return HashSet::new();
    }
    delta
        .into_iter()
        .filter(|id| {
            let (trace_id, span_id) = unpack(id);
            hnsw.get_exact_vector_for_span(trace_id, span_id).is_some()
                && (!masked_only || ivf.is_deleted(trace_id, span_id))
        })
        .collect()
}

/// The IVF delta IDs and the explicit vectors kept for IDs whose width differs from HNSW.
#[cfg(test)]
pub(super) type DeltaWithVectors = (HashSet<[u8; 24]>, HashMap<[u8; 24], Vec<f32>>);

/// Retain both HNSW-backed and dimension-mismatched explicit-vector deltas after an IVF swap.
#[cfg(test)]
pub(super) fn retain_with_vectors(
    delta: HashSet<[u8; 24]>,
    delta_vectors: HashMap<[u8; 24], Vec<f32>>,
    ivf: Option<&IvfVectorIndex>,
    hnsw: &HnswIndex,
    masked_only: bool,
) -> DeltaWithVectors {
    let Some(ivf) = ivf else {
        return (HashSet::new(), HashMap::new());
    };
    let mut kept = retain(delta, Some(ivf), hnsw, masked_only);
    let mut kept_vectors = HashMap::new();
    for (id, vector) in delta_vectors {
        let (trace_id, span_id) = unpack(&id);
        if vector.len() == ivf.dim()
            && (!masked_only || ivf.is_deleted(trace_id, span_id))
        {
            kept.insert(id);
            kept_vectors.insert(id, vector);
        }
    }
    (kept, kept_vectors)
}

/// Remove erased IDs from both IVF delta stores before retaining entries across a secondary-index
/// rebuild. A linked multimodal row can leave an erased span ID in HNSW, so filtering the delta
/// alone is not enough to keep its sidecar vector from becoming searchable again.
#[cfg(test)]
pub(super) fn retain_after_rebuild(
    mut delta: HashSet<[u8; 24]>,
    mut delta_vectors: HashMap<[u8; 24], Vec<f32>>,
    explicit_excluded_ids: &HashSet<[u8; 24]>,
    excluded_traces: &HashSet<TraceId>,
    ivf: Option<&IvfVectorIndex>,
    hnsw: &HnswIndex,
    masked_only: bool,
) -> DeltaWithVectors {
    forget_excluded_with_vectors(
        &mut delta,
        &mut delta_vectors,
        explicit_excluded_ids,
        excluded_traces,
    );
    retain_with_vectors(delta, delta_vectors, ivf, hnsw, masked_only)
}

/// IVF result order: distance, then trace ID, then span ID.
fn cmp_hits(a: &VectorHit, b: &VectorHit) -> Ordering {
    a.distance
        .total_cmp(&b.distance)
        .then_with(|| a.trace_id.0.cmp(&b.trace_id.0))
        .then_with(|| a.span_id.0.cmp(&b.span_id.0))
}

/// A hit ordered by `cmp_hits`, so a max-heap keeps the worst of the best hits on top.
struct Ranked(VectorHit);

impl PartialEq for Ranked {
    fn eq(&self, other: &Self) -> bool {
        cmp_hits(&self.0, &other.0) == Ordering::Equal
    }
}

impl Eq for Ranked {}

impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_hits(&self.0, &other.0)
    }
}

/// The best `limit` exact hits for the IDs of `delta`, scored by `distance` (returning
/// `(distance, similarity)`) on HNSW's full-precision vector, in IVF result order. IDs HNSW no
/// longer holds are skipped. At most `limit` hits are held while scoring, and the result does
/// not depend on the set's iteration order. Production scoring uses `hits_with_vectors`; this
/// form stays for the unit tests that pin the ordering contract.
#[cfg(test)]
pub(super) fn hits(
    delta: &HashSet<[u8; 24]>,
    hnsw: &HnswIndex,
    limit: usize,
    distance: impl FnMut(&[f32]) -> Option<(f32, f32)>,
) -> Vec<VectorHit> {
    hits_with_vectors(delta, &HashMap::new(), &HashMap::new(), hnsw, limit, None, distance)
}

/// Score delta entries using exact full-precision vectors from the primary HNSW (when
/// `target_dim == hnsw.dim()`) or the matching per-dimension HNSW partition.
#[allow(clippy::too_many_arguments)]
pub(super) fn hits_with_partitions(
    delta: &HashSet<[u8; 24]>,
    delta_tenants: &HashMap<[u8; 24], DeltaTenantHashes>,
    hnsw: &HnswIndex,
    partitions: &BTreeMap<usize, HnswIndex>,
    target_dim: usize,
    limit: usize,
    tenant_id: Option<&str>,
    mut distance: impl FnMut(&[f32]) -> Option<(f32, f32)>,
) -> Vec<VectorHit> {
    if limit == 0 || delta.is_empty() {
        return Vec::new();
    }
    let part = if target_dim == hnsw.dim() {
        Some(hnsw)
    } else {
        partitions.get(&target_dim)
    };
    let Some(part) = part else {
        return Vec::new();
    };
    let want_hash = tenant_id.map(crate::storage::ivf_vector::tenant_hash_u64);
    let mut best: BinaryHeap<Ranked> =
        BinaryHeap::with_capacity(limit.min(delta.len()).saturating_add(1));
    for id in delta {
        if let Some(wh) = want_hash {
            let matches = delta_tenants
                .get(id)
                .is_some_and(|tags| tags.contains_hash(wh));
            if !matches {
                continue;
            }
        }
        let (trace_id, span_id) = unpack(id);
        if let Some(vector) = part.get_exact_vector_for_span(trace_id, span_id)
            && let Some((dist, similarity)) = distance(vector)
        {
            let hit = VectorHit {
                node_id: u32::MAX,
                trace_id,
                span_id,
                raw_trace_id: None,
                raw_span_id: None,
                distance: dist,
                similarity,
            };
            if best.len() < limit {
                best.push(Ranked(hit));
            } else if best
                .peek()
                .is_some_and(|worst| cmp_hits(&hit, &worst.0) == Ordering::Less)
            {
                best.pop();
                best.push(Ranked(hit));
            }
        }
    }
    let mut out: Vec<VectorHit> = best.into_iter().map(|r| r.0).collect();
    out.sort_by(cmp_hits);
    out
}

/// Like [`hits`], also scoring explicit vectors whose dimension does not match HNSW's.
/// When `tenant_id` is `Some(want)`, entries are pre-filtered via `delta_tenants` before scoring
/// and before cutting the top-`limit` shortlist so other tenants' updates never starve or alter
/// the caller's top-`limit`.
#[cfg(test)]
pub(super) fn hits_with_vectors(
    delta: &HashSet<[u8; 24]>,
    delta_vectors: &HashMap<[u8; 24], Vec<f32>>,
    delta_tenants: &HashMap<[u8; 24], DeltaTenantHashes>,
    hnsw: &HnswIndex,
    limit: usize,
    tenant_id: Option<&str>,
    mut distance: impl FnMut(&[f32]) -> Option<(f32, f32)>,
) -> Vec<VectorHit> {
    if limit == 0 {
        return Vec::new();
    }
    let want_hash = tenant_id.map(crate::storage::ivf_vector::tenant_hash_u64);
    let mut best: BinaryHeap<Ranked> =
        BinaryHeap::with_capacity(limit.min(delta.len()).saturating_add(1));
    for id in delta {
        if let Some(wh) = want_hash {
            let matches = delta_tenants
                .get(id)
                .is_some_and(|tags| tags.contains_hash(wh));
            if !matches {
                continue;
            }
        }
        let (trace_id, span_id) = unpack(id);
        let vector = delta_vectors
            .get(id)
            .map(Vec::as_slice)
            .or_else(|| hnsw.get_exact_vector_for_span(trace_id, span_id));
        if let Some(vector) = vector
            && let Some((dist, similarity)) = distance(vector)
        {
            let hit = VectorHit {
                node_id: u32::MAX,
                trace_id,
                span_id,
                raw_trace_id: None,
                raw_span_id: None,
                distance: dist,
                similarity,
            };
            if best.len() < limit {
                best.push(Ranked(hit));
            } else if best
                .peek()
                .is_some_and(|worst| cmp_hits(&hit, &worst.0) == Ordering::Less)
            {
                best.pop();
                best.push(Ranked(hit));
            }
        }
    }
    let mut out: Vec<VectorHit> = best.into_iter().map(|r| r.0).collect();
    out.sort_by(cmp_hits);
    out
}

/// Merge IVF hits with delta hits into the best `k`. A delta hit replaces an IVF hit for the
/// same ID, since the delta holds the span's current vector.
pub(super) fn merge(ivf_hits: Vec<VectorHit>, delta_hits: Vec<VectorHit>, k: usize) -> Vec<VectorHit> {
    if delta_hits.is_empty() {
        return ivf_hits;
    }
    let ids: HashSet<[u8; 24]> = delta_hits
        .iter()
        .map(|h| pack_ivf_id(h.trace_id, h.span_id))
        .collect();
    let mut out: Vec<VectorHit> = ivf_hits
        .into_iter()
        .filter(|h| !ids.contains(&pack_ivf_id(h.trace_id, h.span_id)))
        .chain(delta_hits)
        .collect();
    out.sort_by(cmp_hits);
    out.truncate(k);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    use crate::storage::vector::DistanceMetric;

    fn id(n: u8) -> (TraceId, SpanId) {
        (TraceId([n; 16]), SpanId([n; 8]))
    }

    fn hit(n: u8, distance: f32) -> VectorHit {
        let (trace_id, span_id) = id(n);
        VectorHit {
            node_id: n as u32,
            trace_id,
            span_id,
            raw_trace_id: None,
            raw_span_id: None,
            distance,
            similarity: 1.0 - distance,
        }
    }

    #[test]
    fn forget_removes_only_named_ids() {
        let mut delta: HashSet<[u8; 24]> = [1u8, 2, 3]
            .iter()
            .map(|&n| pack_ivf_id(id(n).0, id(n).1))
            .collect();
        forget(&mut delta, &[id(2), id(9)]);
        let mut left: Vec<[u8; 24]> = delta.into_iter().collect();
        left.sort_unstable();
        assert_eq!(
            left,
            vec![pack_ivf_id(id(1).0, id(1).1), pack_ivf_id(id(3).0, id(3).1)]
        );
    }

    #[test]
    fn hits_score_only_ids_hnsw_still_holds() {
        let mut hnsw = HnswIndex::new(2, DistanceMetric::Cosine);
        let (t1, s1) = id(1);
        let (t2, s2) = id(2);
        hnsw.insert(t1, s1, &[1.0, 0.0]);
        hnsw.insert(t2, s2, &[0.0, 1.0]);
        // A deleted span leaves HNSW; the delta must not return it.
        assert!(hnsw.remove(t2, s2));
        let delta: HashSet<[u8; 24]> =
            [pack_ivf_id(t1, s1), pack_ivf_id(t2, s2)].into_iter().collect();
        let got = hits(&delta, &hnsw, 10, |v| Some((1.0 - v[0], v[0])));
        assert_eq!(got.len(), 1);
        assert!(got[0].trace_id == t1 && got[0].span_id == s1);
        assert!(got[0].distance.abs() < 1e-6);
        assert_eq!(got[0].node_id, u32::MAX);
    }

    #[test]
    fn hits_keep_only_the_best_limit_in_order() {
        let mut hnsw = HnswIndex::new(2, DistanceMetric::Cosine);
        let mut delta = HashSet::new();
        for n in 1u8..=6 {
            let (t, s) = id(n);
            // The first component is the distance the closure reports: 0.6, 0.5, ..., 0.1.
            hnsw.insert(t, s, &[0.1 * f32::from(7 - n), 1.0]);
            delta.insert(pack_ivf_id(t, s));
        }
        let mut scored = 0usize;
        let got = hits(&delta, &hnsw, 3, |v| {
            scored += 1;
            Some((v[0], 1.0 - v[0]))
        });
        assert_eq!(scored, 6, "every ID is scored once");
        let order: Vec<u8> = got.iter().map(|h| h.trace_id.0[0]).collect();
        assert_eq!(order, vec![6, 5, 4], "only the 3 nearest, nearest first");
        assert!(hits(&delta, &hnsw, 0, |v| Some((v[0], 0.0))).is_empty());
    }

    #[test]
    fn hits_score_dimension_mismatched_explicit_vector() {
        let hnsw = HnswIndex::new(128, DistanceMetric::Cosine);
        let (trace_id, span_id) = id(8);
        let packed = pack_ivf_id(trace_id, span_id);
        let delta = HashSet::from([packed]);
        let vectors = HashMap::from([(packed, vec![0.0, 1.0, 0.0, 0.0])]);
        let got = hits_with_vectors(&delta, &vectors, &HashMap::new(), &hnsw, 1, None, |v| {
            Some((1.0 - v[1], v[1]))
        });
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].span_id, span_id);
        assert!(got[0].distance.abs() < 1e-6);
    }

    #[test]
    fn tracked_sidecar_vector_updates_after_delta_cap() {
        let (trace_id, span_id) = id(8);
        let path = std::env::temp_dir().join(format!(
            "ivf_delta_cap_{}.tivf",
            SpanId::new_random().to_hex()
        ));
        let ivf = IvfVectorIndex::build_and_save(
            &[IvfVectorItem {
                trace_id,
                span_id,
                tenant_id: String::new(),
                vector: vec![1.0, 0.0],
            }],
            &IvfBuildConfig {
                dim: 2,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                ..IvfBuildConfig::default()
            },
            &path,
        )
        .expect("build test IVF index");
        ivf.mark_deleted(&[(trace_id, span_id)]);

        let packed = pack_ivf_id(trace_id, span_id);
        let mut delta = HashSet::with_capacity(MAX_IVF_DELTA_IDS);
        for n in 0..(MAX_IVF_DELTA_IDS - 1) {
            let mut filler = [0u8; 24];
            filler[..8].copy_from_slice(&(n as u64).to_le_bytes());
            delta.insert(filler);
        }
        delta.insert(packed);
        assert_eq!(delta.len(), MAX_IVF_DELTA_IDS);
        let mut vectors = HashMap::new();
        let mut tenants = HashMap::new();
        let mut tags_a = DeltaTenantHashes::default();
        tags_a.push_str("tenant_a");
        let mut tags_b = DeltaTenantHashes::default();
        tags_b.push_str("tenant_b");
        note_indexed(
            &mut delta,
            &mut vectors,
            &mut tenants,
            Some(&ivf),
            128,
            trace_id,
            span_id,
            &[0.1, 0.2],
            tags_a,
        );
        note_indexed(
            &mut delta,
            &mut vectors,
            &mut tenants,
            Some(&ivf),
            128,
            trace_id,
            span_id,
            &[0.3, 0.4],
            tags_b,
        );
        assert_eq!(vectors.get(&packed), Some(&vec![0.3, 0.4]));
        assert_eq!(tenants.get(&packed), Some(&tags_b));

        drop(ivf);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn rebuild_retains_mismatched_sidecar_and_drops_erased_id_and_trace_sidecars() {
        let (trace_id, span_id) = id(9);
        let erased_id = pack_ivf_id(id(10).0, id(10).1);
        let erased_trace_id = pack_ivf_id(id(11).0, id(11).1);
        let path = std::env::temp_dir().join(format!(
            "ivf_delta_rebuild_{}.tivf",
            SpanId::new_random().to_hex()
        ));
        let ivf = IvfVectorIndex::build_and_save(
            &[IvfVectorItem {
                trace_id,
                span_id,
                tenant_id: String::new(),
                vector: vec![1.0, 0.0],
            }],
            &IvfBuildConfig {
                dim: 2,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                ..IvfBuildConfig::default()
            },
            &path,
        )
        .expect("build test IVF index");
        let kept_id = pack_ivf_id(trace_id, span_id);
        let delta = HashSet::from([kept_id, erased_id, erased_trace_id]);
        let vectors = HashMap::from([
            (kept_id, vec![0.1, 0.2]),
            (erased_id, vec![0.3, 0.4]),
            (erased_trace_id, vec![0.5, 0.6]),
        ]);
        let hnsw = HnswIndex::new(128, DistanceMetric::Cosine);
        let (kept_delta, kept_vectors) = retain_after_rebuild(
            delta,
            vectors,
            &HashSet::from([erased_id]),
            &HashSet::from([id(11).0]),
            Some(&ivf),
            &hnsw,
            false,
        );
        assert_eq!(kept_delta, HashSet::from([kept_id]));
        assert_eq!(kept_vectors.get(&kept_id), Some(&vec![0.1, 0.2]));
        assert!(!kept_vectors.contains_key(&erased_id));
        assert!(!kept_vectors.contains_key(&erased_trace_id));
        assert_eq!(
            hits_with_vectors(&kept_delta, &kept_vectors, &HashMap::new(), &hnsw, 1, None, |v| {
                Some((v[0], v[1]))
            })
            .len(),
            1,
            "the mismatched vector remains searchable after rebuild"
        );

        drop(ivf);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn production_partition_delta_note_retain_and_hits_cover_overflow_and_tenant_filter() {
        let mut hnsw = HnswIndex::new(128, DistanceMetric::Cosine);
        let mut parts: BTreeMap<usize, HnswIndex> = BTreeMap::new();
        let mut p3 = HnswIndex::new(3, DistanceMetric::Cosine);
        let (t1, s1) = id(21);
        let (t2, s2) = id(22);
        let (t3, s3) = id(23);
        p3.insert(t1, s1, &[1.0, 0.0, 0.0]);
        p3.insert(t2, s2, &[0.0, 1.0, 0.0]);
        p3.insert(t3, s3, &[0.0, 0.0, 1.0]);
        parts.insert(3, p3);
        hnsw.insert(t1, s1, &[0.0f32; 128]);

        let mut delta = HashSet::new();
        let mut tenants = HashMap::new();
        let mut tags_a = DeltaTenantHashes::default();
        tags_a.push_str("tenant_a");
        let mut tags_b = DeltaTenantHashes::default();
        tags_b.push_str("tenant_b");

        assert!(!note_indexed_for_dim(&mut delta, &mut tenants, 3, t1, s1, 3, tags_a));
        assert!(!note_indexed_for_dim(&mut delta, &mut tenants, 3, t2, s2, 3, tags_b));
        assert!(!note_indexed_for_dim(&mut delta, &mut tenants, 3, t3, s3, 3, tags_a));
        // Wrong dim is ignored without overflowing.
        assert!(!note_indexed_for_dim(&mut delta, &mut tenants, 3, id(24).0, id(24).1, 4, tags_a));
        assert_eq!(delta.len(), 3);

        // Tenant-filtered scoring through `hits_with_partitions`.
        let hits_a = hits_with_partitions(
            &delta,
            &tenants,
            &hnsw,
            &parts,
            3,
            5,
            Some("tenant_a"),
            |v| Some((1.0 - v[0], v[0])),
        );
        assert_eq!(hits_a.len(), 2);
        assert_eq!(hits_a[0].span_id, s1);
        assert!(hits_a.iter().all(|h| h.span_id != s2));

        // `retain_after_rebuild_with_partitions` drops erased ID/trace and keeps partition-backed live IDs.
        let retained = retain_after_rebuild_with_partitions(
            delta.clone(),
            &HashSet::from([pack_ivf_id(t3, s3)]),
            &HashSet::from([t2]),
            None,
            Some(3),
            &hnsw,
            &parts,
            false,
        );
        assert_eq!(retained, HashSet::from([pack_ivf_id(t1, s1)]));

        // Overflow detection at `MAX_IVF_DELTA_IDS`.
        let mut full = HashSet::with_capacity(MAX_IVF_DELTA_IDS);
        for n in 0..MAX_IVF_DELTA_IDS {
            let mut key = [0u8; 24];
            key[..8].copy_from_slice(&(n as u64).to_le_bytes());
            full.insert(key);
        }
        assert!(
            note_indexed_for_dim(&mut full, &mut tenants, 3, t1, s1, 3, tags_a),
            "exceeding MAX_IVF_DELTA_IDS must signal overflow"
        );
        // Existing tracked ID still updates without signaling overflow.
        let existing_t = TraceId([0u8; 16]);
        let existing_s = SpanId([0u8; 8]);
        assert!(!note_indexed_for_dim(
            &mut full,
            &mut tenants,
            3,
            existing_t,
            existing_s,
            3,
            tags_a
        ));
    }

    #[test]
    fn forget_erased_drops_named_ids_and_erased_traces_only() {
        let mut delta: HashSet<[u8; 24]> = [1u8, 2, 3, 4]
            .iter()
            .map(|&n| pack_ivf_id(id(n).0, id(n).1))
            .collect();
        let ids: HashSet<[u8; 24]> = [pack_ivf_id(id(1).0, id(1).1)].into_iter().collect();
        let traces: HashSet<TraceId> = [id(3).0].into_iter().collect();
        forget_erased(&mut delta, &ids, &traces);
        let mut left: Vec<[u8; 24]> = delta.into_iter().collect();
        left.sort_unstable();
        assert_eq!(
            left,
            vec![pack_ivf_id(id(2).0, id(2).1), pack_ivf_id(id(4).0, id(4).1)]
        );
    }

    /// A deleted span whose ID a linked voice turn still names: the rebuilt HNSW holds the voice
    /// turn's vector under that ID, so `retain` alone would keep it. Forgetting the erased IDs
    /// first leaves it out.
    #[test]
    fn erased_id_with_linked_vector_is_not_retained() {
        let mut hnsw = HnswIndex::new(2, DistanceMetric::Cosine);
        let (t, s) = id(7);
        hnsw.insert(t, s, &[0.0, 1.0]);
        let mut delta: HashSet<[u8; 24]> = [pack_ivf_id(t, s)].into_iter().collect();
        let erased: HashSet<[u8; 24]> = delta.clone();
        forget_erased(&mut delta, &erased, &HashSet::new());
        assert!(delta.is_empty());
        assert!(hits(&delta, &hnsw, 10, |v| Some((v[0], 1.0 - v[0]))).is_empty());
    }

    #[test]
    fn excluded_ids_and_traces_drop_sidecar_vectors() {
        let kept = pack_ivf_id(id(1).0, id(1).1);
        let excluded_id = pack_ivf_id(id(2).0, id(2).1);
        let excluded_trace = pack_ivf_id(id(3).0, id(3).1);
        let mut delta = HashSet::from([kept, excluded_id, excluded_trace]);
        let mut vectors = HashMap::from([
            (kept, vec![1.0, 0.0]),
            (excluded_id, vec![0.0, 1.0]),
            (excluded_trace, vec![0.5, 0.5]),
        ]);
        let ids = HashSet::from([excluded_id]);
        let traces = HashSet::from([id(3).0]);

        forget_excluded_with_vectors(&mut delta, &mut vectors, &ids, &traces);

        assert_eq!(delta, HashSet::from([kept]));
        assert_eq!(vectors, HashMap::from([(kept, vec![1.0, 0.0])]));
    }

    #[test]
    fn merge_prefers_delta_hit_and_keeps_best_k() {
        let ivf_hits = vec![hit(1, 0.1), hit(2, 0.3), hit(3, 0.5)];
        // ID 2 also comes from the delta with its current vector.
        let delta_hits = vec![hit(2, 0.05), hit(4, 0.2)];
        let got = merge(ivf_hits, delta_hits, 3);
        let order: Vec<u8> = got.iter().map(|h| h.trace_id.0[0]).collect();
        assert_eq!(order, vec![2, 1, 4]);
        assert!((got[0].distance - 0.05).abs() < 1e-6, "the delta distance replaces the IVF one");
    }

    #[test]
    fn merge_without_delta_hits_returns_ivf_hits_unchanged() {
        let ivf_hits = vec![hit(1, 0.1), hit(2, 0.3)];
        let got = merge(ivf_hits, Vec::new(), 1);
        assert_eq!(got.len(), 2, "IVF hits are already cut to k by the index");
    }

    #[test]
    fn hits_pre_filter_by_tenant_before_cutting_shortlist() {
        let mut hnsw = HnswIndex::new(2, DistanceMetric::Cosine);
        let mut delta = HashSet::new();
        let mut tenants = HashMap::new();
        let mut tags_a = DeltaTenantHashes::default();
        tags_a.push_str("tenant_a");
        // 100 tenant_a entries all closer than tenant_b's entry.
        for n in 1u8..=100 {
            let (t, s) = id(n);
            let packed = pack_ivf_id(t, s);
            hnsw.insert(t, s, &[0.0001 * f32::from(n), 1.0]);
            delta.insert(packed);
            tenants.insert(packed, tags_a);
        }
        let (tb, sb) = id(200);
        let packed_b = pack_ivf_id(tb, sb);
        hnsw.insert(tb, sb, &[0.5, 1.0]);
        delta.insert(packed_b);
        let mut tags_b = DeltaTenantHashes::default();
        tags_b.push_str("tenant_b");
        tenants.insert(packed_b, tags_b);

        let mut scored = 0usize;
        let got = hits_with_vectors(
            &delta,
            &HashMap::new(),
            &tenants,
            &hnsw,
            1,
            Some("tenant_b"),
            |v| {
                scored += 1;
                Some((v[0], 1.0 - v[0]))
            },
        );
        assert_eq!(scored, 1, "only matching tenant entries are scored");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].trace_id, tb);
        assert_eq!(got[0].span_id, sb);
    }
}
