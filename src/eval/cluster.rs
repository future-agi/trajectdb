//! Semantic Clustering (Failures, Spans, Traces, Users, Sessions) via O(N*k*d) k-means++
//! and Mini-Batch Spherical K-Means over embeddings, with automatic TF-IDF labeling,
//! entity metrics (distinct users/traces, cost, latency, error rate), and hourly trend buckets.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codec::json::JsonValue;
use crate::model::ids::{Rng64, SpanId, TraceId};
use crate::storage::fulltext::tokenize;
use crate::storage::vector::{cosine_similarity, l2_normalize};

#[derive(Debug, Clone)]
pub struct FailureItem {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub tool_name: String,
    pub summary_text: String,
    pub embedding: Vec<f32>,
    pub user_id: String,
    pub start_ns: u64,
    pub duration_ms: f64,
    pub cost_usd: f64,
    pub is_error: bool,
    pub entity_id: String,
}

#[derive(Debug, Clone)]
pub struct FailureCluster {
    pub cluster_id: usize,
    pub label: String,
    pub count: usize,
    pub avg_cohesion: f32,
    pub top_tools: Vec<String>,
    pub sample_trace_ids: Vec<TraceId>,
    pub sample_messages: Vec<String>,
    pub distinct_users: usize,
    pub distinct_traces: usize,
    pub avg_latency_ms: f64,
    pub total_cost_usd: f64,
    pub error_rate: f64,
    /// Hourly `(bucket_start_ns, count)` trend buckets for time-series cluster charts.
    pub trend_buckets: Vec<(i64, usize)>,
}

impl FailureCluster {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("cluster_id".into(), JsonValue::Int(self.cluster_id as i64));
        m.insert("label".into(), JsonValue::String(self.label.clone()));
        m.insert("count".into(), JsonValue::Int(self.count as i64));
        m.insert("avg_cohesion".into(), JsonValue::Float(self.avg_cohesion as f64));
        m.insert("distinct_users".into(), JsonValue::Int(self.distinct_users as i64));
        m.insert("distinct_traces".into(), JsonValue::Int(self.distinct_traces as i64));
        m.insert("avg_latency_ms".into(), JsonValue::Float(self.avg_latency_ms));
        m.insert("total_cost_usd".into(), JsonValue::Float(self.total_cost_usd));
        m.insert("error_rate".into(), JsonValue::Float(self.error_rate));
        m.insert(
            "top_tools".into(),
            JsonValue::Array(self.top_tools.iter().map(|t| JsonValue::String(t.clone())).collect()),
        );
        m.insert(
            "sample_trace_ids".into(),
            JsonValue::Array(
                self.sample_trace_ids
                    .iter()
                    .map(|t| JsonValue::String(t.to_hex()))
                    .collect(),
            ),
        );
        m.insert(
            "sample_messages".into(),
            JsonValue::Array(
                self.sample_messages
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "trend_buckets".into(),
            JsonValue::Array(
                self.trend_buckets
                    .iter()
                    .map(|(ts, cnt)| {
                        let mut b = BTreeMap::new();
                        b.insert("bucket_ns".into(), JsonValue::Int(*ts));
                        b.insert("count".into(), JsonValue::Int(*cnt as i64));
                        JsonValue::Object(b)
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

/// Group agent spans/traces/users/sessions/failures into `k` semantic clusters using:
/// 1. O(N*k*d) incremental k-means++ seeding (cached `min_dist_sq` instead of O(N*k^2*d)!).
/// 2. Exact Lloyd spherical k-means for `<= 8,192` items, or Mini-Batch Spherical K-Means
///    (`batch_size = 2048`, 25 epochs) for `> 8,192` items!
/// 3. TF-IDF root-cause / topic labeling + per-cluster entity metrics & hourly trend graph!
pub fn cluster_failures(items: &[FailureItem], k_req: usize) -> Vec<FailureCluster> {
    if items.is_empty() {
        return Vec::new();
    }
    let k = k_req.clamp(1, items.len());
    let dim = items[0].embedding.len().max(1);
    let mut rng = Rng64::from_seed(0xFA11_C105_7E42_0001);

    // 1. O(N * k * d) incremental k-means++ seeding (caches min_dist_sq to closest centroid so far!)
    let mut centroids: Vec<Vec<f32>> = Vec::with_capacity(k);
    centroids.push(items[0].embedding.clone());
    let mut min_dist_sq: Vec<f64> = vec![f64::INFINITY; items.len()];

    while centroids.len() < k {
        let newest = centroids.last().unwrap();
        let mut total_w = 0.0f64;
        for (i, item) in items.iter().enumerate() {
            let d = (1.0 - cosine_similarity(&item.embedding, newest)).max(0.0) as f64;
            let d2 = d * d;
            if d2 < min_dist_sq[i] {
                min_dist_sq[i] = d2;
            }
            total_w += min_dist_sq[i];
        }
        let chosen = if total_w <= 1e-12 {
            centroids.len() % items.len()
        } else {
            let mut target = rng.next_f64() * total_w;
            let mut idx = items.len() - 1;
            for (i, &w) in min_dist_sq.iter().enumerate() {
                if target <= w {
                    idx = i;
                    break;
                }
                target -= w;
            }
            idx
        };
        centroids.push(items[chosen].embedding.clone());
    }

    // 2. Spherical K-Means (Exact Lloyd for <= 8192 items, Mini-Batch K-Means for large scale!)
    let mut assignments = vec![0usize; items.len()];
    if items.len() <= 8_192 {
        for _ in 0..20 {
            let mut changed = false;
            for (i, item) in items.iter().enumerate() {
                let mut best_c = 0;
                let mut best_sim = f32::NEG_INFINITY;
                for (ci, cent) in centroids.iter().enumerate() {
                    let sim = cosine_similarity(&item.embedding, cent);
                    if sim > best_sim {
                        best_sim = sim;
                        best_c = ci;
                    }
                }
                if assignments[i] != best_c {
                    assignments[i] = best_c;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
            let mut sums = vec![vec![0.0f32; dim]; k];
            let mut counts = vec![0usize; k];
            for (item, &c) in items.iter().zip(&assignments) {
                counts[c] += 1;
                for (slot, &val) in sums[c].iter_mut().zip(item.embedding.iter()) {
                    *slot += val;
                }
            }
            for c in 0..k {
                if counts[c] > 0 {
                    l2_normalize(&mut sums[c]);
                    centroids[c] = sums[c].clone();
                }
            }
        }
    } else {
        // Sculley (WWW 2010) Mini-Batch Spherical K-Means: O(epochs * batch * k * d)
        const BATCH_SIZE: usize = 2_048;
        const EPOCHS: usize = 25;
        let mut cent_counts = vec![0u64; k];
        let mut batch_idx = Vec::with_capacity(BATCH_SIZE);
        for _ in 0..EPOCHS {
            batch_idx.clear();
            for _ in 0..BATCH_SIZE {
                let idx = (rng.next_u64() as usize) % items.len();
                batch_idx.push(idx);
            }
            let mut batch_assign = Vec::with_capacity(BATCH_SIZE);
            for &idx in &batch_idx {
                let emb = &items[idx].embedding;
                let mut best_c = 0;
                let mut best_sim = f32::NEG_INFINITY;
                for (ci, cent) in centroids.iter().enumerate() {
                    let sim = cosine_similarity(emb, cent);
                    if sim > best_sim {
                        best_sim = sim;
                        best_c = ci;
                    }
                }
                batch_assign.push(best_c);
            }
            for (&idx, &c) in batch_idx.iter().zip(&batch_assign) {
                cent_counts[c] += 1;
                let eta = 1.0f32 / (cent_counts[c] as f32);
                let one_minus = 1.0 - eta;
                for (slot, &val) in centroids[c].iter_mut().zip(items[idx].embedding.iter()) {
                    *slot = *slot * one_minus + val * eta;
                }
            }
            for c in 0..k {
                if cent_counts[c] > 0 {
                    l2_normalize(&mut centroids[c]);
                }
            }
        }
        // Final exact assignment pass
        for (i, item) in items.iter().enumerate() {
            let mut best_c = 0;
            let mut best_sim = f32::NEG_INFINITY;
            for (ci, cent) in centroids.iter().enumerate() {
                let sim = cosine_similarity(&item.embedding, cent);
                if sim > best_sim {
                    best_sim = sim;
                    best_c = ci;
                }
            }
            assignments[i] = best_c;
        }
    }

    // 3. Build global document frequency for TF-IDF cluster labeling (sampled at <= 8192 docs for O(1) labeling)
    let df_stride = (items.len() / 8_192).max(1);
    let mut global_df: HashMap<String, usize> = HashMap::new();
    let mut df_docs = 0usize;
    for item in items.iter().step_by(df_stride) {
        df_docs += 1;
        let uniq: HashSet<String> = tokenize(&item.summary_text).into_iter().collect();
        for tok in uniq {
            *global_df.entry(tok).or_insert(0) += 1;
        }
    }
    let total_docs = df_docs.max(1) as f64;

    // 4. Assemble cluster reports with entity metrics & hourly trend buckets
    let mut grouped: Vec<Vec<&FailureItem>> = vec![Vec::new(); k];
    for (item, &c) in items.iter().zip(&assignments) {
        grouped[c].push(item);
    }

    let mut clusters = Vec::new();
    const HOUR_NS: u64 = 3_600_000_000_000;
    for (ci, members) in grouped.into_iter().enumerate() {
        if members.is_empty() {
            continue;
        }
        let mut term_tf: HashMap<String, usize> = HashMap::new();
        let mut tool_counts: HashMap<String, usize> = HashMap::new();
        let mut users: HashSet<&str> = HashSet::new();
        let mut traces: HashSet<TraceId> = HashSet::new();
        let mut trend: BTreeMap<i64, usize> = BTreeMap::new();
        let mut sim_sum = 0.0f32;
        let mut latency_sum = 0.0f64;
        let mut cost_sum = 0.0f64;
        let mut err_cnt = 0usize;

        let tf_stride = (members.len() / 4_096).max(1);
        for (mi, m) in members.iter().enumerate() {
            sim_sum += cosine_similarity(&m.embedding, &centroids[ci]);
            latency_sum += m.duration_ms;
            cost_sum += m.cost_usd;
            if m.is_error {
                err_cnt += 1;
            }
            if !m.user_id.is_empty() {
                users.insert(m.user_id.as_str());
            }
            traces.insert(m.trace_id);
            if m.start_ns > 0 {
                let hr = ((m.start_ns / HOUR_NS) * HOUR_NS) as i64;
                *trend.entry(hr).or_insert(0) += 1;
            }
            if !m.tool_name.is_empty() {
                *tool_counts.entry(m.tool_name.clone()).or_insert(0) += 1;
            }
            if mi % tf_stride == 0 {
                for tok in tokenize(&m.summary_text) {
                    if tok.len() >= 3 && !is_stopword(&tok) {
                        *term_tf.entry(tok).or_insert(0) += 1;
                    }
                }
            }
        }

        let mut scored_terms: Vec<(f64, String)> = term_tf
            .into_iter()
            .map(|(t, tf)| {
                let df = *global_df.get(&t).unwrap_or(&1) as f64;
                let idf = ((total_docs + 1.0) / (df + 0.5)).ln() + 1.0;
                ((tf as f64) * idf, t)
            })
            .collect();
        scored_terms.sort_by(|a, b| b.0.total_cmp(&a.0));
        let label = scored_terms
            .into_iter()
            .take(4)
            .map(|(_, t)| t)
            .collect::<Vec<_>>()
            .join(" / ");

        let mut tools_sorted: Vec<(usize, String)> =
            tool_counts.into_iter().map(|(t, c)| (c, t)).collect();
        tools_sorted.sort_by_key(|a| std::cmp::Reverse(a.0));

        let mut sample_traces = Vec::new();
        let mut sample_msgs = Vec::new();
        for m in members.iter().take(5) {
            if !sample_traces.contains(&m.trace_id) {
                sample_traces.push(m.trace_id);
            }
            let preview: String = m.summary_text.chars().take(160).collect();
            sample_msgs.push(preview);
        }

        let n_f = members.len() as f64;
        clusters.push(FailureCluster {
            cluster_id: ci,
            label: if label.is_empty() {
                format!("cluster_{ci}")
            } else {
                label
            },
            count: members.len(),
            avg_cohesion: sim_sum / (members.len() as f32),
            top_tools: tools_sorted.into_iter().take(3).map(|(_, t)| t).collect(),
            sample_trace_ids: sample_traces,
            sample_messages: sample_msgs,
            distinct_users: users.len(),
            distinct_traces: traces.len(),
            avg_latency_ms: latency_sum / n_f,
            total_cost_usd: cost_sum,
            error_rate: err_cnt as f64 / n_f,
            trend_buckets: trend.into_iter().collect(),
        });
    }

    clusters.sort_by_key(|a| std::cmp::Reverse(a.count));
    for (idx, c) in clusters.iter_mut().enumerate() {
        c.cluster_id = idx;
    }
    clusters
}

fn is_stopword(s: &str) -> bool {
    matches!(
        s,
        "the" | "and" | "for" | "with" | "from" | "that" | "this" | "was" | "are" | "not" | "error"
    )
}
