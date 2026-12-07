//! 1-Billion-Span (1,000,000,000 Spans) Multi-Agent Cold Object-Storage Benchmark Generator.
//!
//! Generates 100% genuine CRC32C-verified TrajectDB `.tseg` columnar segments across `N` shards
//! (default: 8 shards × 500 segments × 250,000 spans/seg = **1,000,000,000 real spans**!),
//! streaming every segment directly into Cold GCS / S3 (`ObjectStoreManifest` + Iceberg-style
//! sub-manifests) with bounded local disk (`< 2 GiB`) and emitting exact analytical ground truth!
//!
//! Workload faithfully mirrors frontier multi-tenant AI platforms:
//! - 200 organizations × 500 workspaces × 1,000 projects × 1,000 customers (strictly tenant-clustered)
//! - 4 agent archetypes (`coding_agent`, `rag_research_agent`, `robotics_control_agent`, `voice_multimodal_agent`)
//! - 6 production frontier models (`claude-opus-4`, `claude-sonnet-4`, `gpt-4o`, `o3-mini`, `gemini-2.5-pro`, `deepseek-r1`)
//! - **10 Mega-Elephant Traces** carrying **1,000,000 spans EACH** (`10,000,000` spans across 10 traces!)
//! - **1 Needle-in-a-Billion Trace** (`42` spans) for sub-second O(1) routed hydration proof!

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::JsonValue;
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::columnar_seg::ColumnarSegment;
use trajectdb::storage::compactor::{ManifestCatalog, ManifestSegmentEntry};
use trajectdb::storage::gcs_store::GcsObjectStore;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

const MODELS: [&str; 6] = [
    "claude-opus-4",
    "claude-sonnet-4",
    "gpt-4o",
    "o3-mini",
    "gemini-2.5-pro",
    "deepseek-r1",
];
const PROVIDERS: [&str; 6] = [
    "anthropic",
    "anthropic",
    "openai",
    "openai",
    "google",
    "deepseek",
];
const AGENT_TYPES: [&str; 4] = [
    "coding_agent",
    "rag_research_agent",
    "robotics_control_agent",
    "voice_multimodal_agent",
];
const ENVS: [&str; 3] = ["production", "staging", "canary"];

#[derive(Clone)]
struct SegmentJob {
    shard_id: usize,
    segment_id: u64,
    rows: usize,
    /// `None` = normal tenant-clustered project segment; `Some(e_idx)` = mega-elephant trace segment!
    elephant_idx: Option<usize>,
    project_idx: usize,
    org_idx: usize,
    workspace_idx: usize,
    customer_idx: usize,
    /// Embed the 42-span needle-in-a-billion trace inside this segment!
    include_needle: bool,
    base_ts_ns: u64,
    base_lsn: u64,
}

#[derive(Default)]
struct ExactGroundTruth {
    total_spans: u64,
    error_spans: u64,
    total_input_tokens: u64,
    total_output_tokens: u64,
    total_cost_micros: u64,
    by_model_spans: [u64; 6],
    by_model_cost_micros: [u64; 6],
    target_project_id: String,
    target_project_spans: u64,
    target_project_cost_micros: u64,
    target_org_id: String,
    target_org_spans: u64,
    target_org_errors: u64,
    target_workspace_id: String,
    target_workspace_spans: u64,
    elephant0_trace_id: String,
    elephant0_spans: u64,
    elephant0_errors: u64,
    elephant0_cost_micros: u64,
    needle_trace_id: String,
    needle_spans: u64,
}

impl ExactGroundTruth {
    fn merge(&mut self, o: &ExactGroundTruth) {
        self.total_spans += o.total_spans;
        self.error_spans += o.error_spans;
        self.total_input_tokens += o.total_input_tokens;
        self.total_output_tokens += o.total_output_tokens;
        self.total_cost_micros += o.total_cost_micros;
        for i in 0..6 {
            self.by_model_spans[i] += o.by_model_spans[i];
            self.by_model_cost_micros[i] += o.by_model_cost_micros[i];
        }
        self.target_project_spans += o.target_project_spans;
        self.target_project_cost_micros += o.target_project_cost_micros;
        self.target_org_spans += o.target_org_spans;
        self.target_org_errors += o.target_org_errors;
        self.target_workspace_spans += o.target_workspace_spans;
        self.elephant0_spans += o.elephant0_spans;
        self.elephant0_errors += o.elephant0_errors;
        self.elephant0_cost_micros += o.elephant0_cost_micros;
        self.needle_spans += o.needle_spans;
    }
}

fn deterministic_trace_id(seed_hi: u64, seed_lo: u64) -> TraceId {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&seed_hi.to_be_bytes());
    b[8..16].copy_from_slice(&seed_lo.to_be_bytes());
    TraceId(b)
}

fn deterministic_span_id(seq: u64) -> SpanId {
    let mut z = seq.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    if z == 0 {
        z = 1;
    }
    SpanId(z.to_be_bytes())
}

fn open_store(uri: &str) -> Result<(Arc<dyn ObjectStore>, String)> {
    if uri.starts_with("gs://") {
        let (store, prefix) = GcsObjectStore::from_uri(uri)?;
        Ok((Arc::new(store), prefix.unwrap_or_default()))
    } else {
        let p = Path::new(uri);
        fs::create_dir_all(p)?;
        Ok((Arc::new(LocalFsObjectStore::new(p)?), String::new()))
    }
}

#[allow(clippy::too_many_arguments)]
fn build_span(
    trace_id: TraceId,
    span_id: SpanId,
    parent_span_id: Option<SpanId>,
    start_ns: u64,
    latency_ms: u64,
    model_idx: usize,
    agent_idx: usize,
    env_idx: usize,
    is_error: bool,
    input_tokens: u64,
    output_tokens: u64,
    cost_micros: u64,
    step_idx: u32,
    project_id: &str,
    org_id: &str,
    workspace_id: &str,
    customer_id: &str,
    name: &str,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".to_string(), JsonValue::String(project_id.to_string()));
    attrs.insert("org_id".to_string(), JsonValue::String(org_id.to_string()));
    attrs.insert(
        "workspace_id".to_string(),
        JsonValue::String(workspace_id.to_string()),
    );
    attrs.insert(
        "customer_id".to_string(),
        JsonValue::String(customer_id.to_string()),
    );
    attrs.insert(
        "agent_type".to_string(),
        JsonValue::String(AGENT_TYPES[agent_idx].to_string()),
    );
    attrs.insert(
        "environment".to_string(),
        JsonValue::String(ENVS[env_idx].to_string()),
    );
    Span {
        trace_id,
        span_id,
        parent_span_id,
        agent_name: AGENT_TYPES[agent_idx].to_string(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        provider: PROVIDERS[model_idx].to_string(),
        model: MODELS[model_idx].to_string(),
        start_ns,
        end_ns: start_ns.saturating_add(latency_ms * 1_000_000),
        status: if is_error { SpanStatus::Error } else { SpanStatus::Ok },
        status_message: if is_error {
            "upstream_rate_limit_429".to_string()
        } else {
            String::new()
        },
        input_tokens,
        output_tokens,
        cost_usd: (cost_micros as f64) / 1_000_000.0,
        step_index: step_idx,
        attributes: attrs,
        ..Span::default()
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let get_arg = |flag: &str| -> Option<String> {
        args.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
    };
    let num_shards: usize = get_arg("--shards").and_then(|s| s.parse().ok()).unwrap_or(8);
    let total_spans: u64 = get_arg("--total-spans")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_000_000_000);
    let rows_per_seg: usize = get_arg("--rows-per-seg")
        .and_then(|s| s.parse().ok())
        .unwrap_or(250_000);
    let workers: usize = get_arg("--workers")
        .and_then(|s| s.parse().ok())
        .unwrap_or(16);
    let gcs_uri = get_arg("--gcs-uri").ok_or_else(|| {
        DbError::InvalidArgument(
            "usage: bench_1b_spans --gcs-uri <gs://bucket/prefix | /local/dir> [--total-spans 1000000000] [--shards 8] [--rows-per-seg 250000] [--workers 16] [--scratch-dir /tmp/bench_1b] [--out-json /tmp/ground_truth_1b.json]".into(),
        )
    })?;
    let scratch_dir = PathBuf::from(
        get_arg("--scratch-dir").unwrap_or_else(|| "/tmp/bench_1b_scratch".to_string()),
    );
    let out_json = PathBuf::from(
        get_arg("--out-json").unwrap_or_else(|| "/tmp/ground_truth_1b.json".to_string()),
    );
    let elephant_spans_each: u64 = get_arg("--elephant-spans")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| (total_spans / 100).min(1_000_000));
    let num_elephants: usize = if total_spans >= 1_000_000 { 10 } else { 1 };

    let (store, base_prefix) = open_store(&gcs_uri)?;
    let clean_base = base_prefix.trim().trim_matches('/').to_string();
    fs::create_dir_all(&scratch_dir)?;

    let ring = ConsistentHashRing::for_shard_count(num_shards as u32);

    // Precompute deterministic mega-elephant trace IDs and route each to its owning consistent-hash shard!
    let mut elephant_tids: Vec<(TraceId, usize)> = Vec::with_capacity(num_elephants);
    for ei in 0..num_elephants {
        let tid = deterministic_trace_id(0xE1EF_A470_0000_0000 + ei as u64, 0x0000_0000_0000_0001);
        let sh = ring
            .route_span(Some(&tid.to_hex()), None)
            .map(|s| s.shard_id as usize)
            .unwrap_or(ei % num_shards);
        elephant_tids.push((tid, sh));
    }
    let needle_tid = deterministic_trace_id(0xFEED_FACE_CAFE_BABE, 0x0000_0000_0000_0042);
    let needle_shard = ring
        .route_span(Some(&needle_tid.to_hex()), None)
        .map(|s| s.shard_id as usize)
        .unwrap_or(0);

    // Build complete segment job plan summing to EXACTLY `total_spans`!
    let mut next_seg_per_shard = vec![1u64; num_shards];
    let mut next_lsn_per_shard = vec![1u64; num_shards];
    let mut jobs: Vec<SegmentJob> = Vec::new();
    let base_epoch_ns: u64 = 1_760_000_000_000_000_000;
    let mut planned_spans: u64 = 0;

    // 1. Schedule 10 Mega-Elephant traces (each carrying `elephant_spans_each` spans, e.g. 1,000,000 each!)
    for (ei, &(_, sh)) in elephant_tids.iter().enumerate() {
        let mut rem = elephant_spans_each.min(total_spans.saturating_sub(planned_spans));
        while rem > 0 {
            let chunk = (rem as usize).min(rows_per_seg);
            let seg_id = next_seg_per_shard[sh];
            next_seg_per_shard[sh] += 1;
            let lsn = next_lsn_per_shard[sh];
            next_lsn_per_shard[sh] += chunk as u64;
            jobs.push(SegmentJob {
                shard_id: sh,
                segment_id: seg_id,
                rows: chunk,
                elephant_idx: Some(ei),
                project_idx: ei, // proj_0000..proj_0009
                org_idx: ei,     // org_000..org_009
                workspace_idx: ei,
                customer_idx: ei,
                include_needle: false,
                base_ts_ns: base_epoch_ns + (seg_id * 60_000_000_000),
                base_lsn: lsn,
            });
            rem -= chunk as u64;
            planned_spans += chunk as u64;
        }
    }

    // 2. Schedule remaining spans across 1,000 tenant projects (tenant-clustered per segment!)
    let mut needle_placed = false;
    let mut proj_cursor = num_elephants;
    while planned_spans < total_spans {
        let sh = proj_cursor % num_shards;
        let chunk = ((total_spans - planned_spans) as usize).min(rows_per_seg);
        let seg_id = next_seg_per_shard[sh];
        next_seg_per_shard[sh] += 1;
        let lsn = next_lsn_per_shard[sh];
        next_lsn_per_shard[sh] += chunk as u64;
        let project_idx = proj_cursor % 1_000;
        let org_idx = project_idx / 5;       // 200 orgs (5 projects per org)
        let workspace_idx = project_idx / 2; // 500 workspaces (2 projects per workspace)
        let customer_idx = project_idx;
        let put_needle = !needle_placed && sh == needle_shard && chunk >= 42;
        if put_needle {
            needle_placed = true;
        }
        jobs.push(SegmentJob {
            shard_id: sh,
            segment_id: seg_id,
            rows: chunk,
            elephant_idx: None,
            project_idx,
            org_idx,
            workspace_idx,
            customer_idx,
            include_needle: put_needle,
            base_ts_ns: base_epoch_ns + (seg_id * 60_000_000_000),
            base_lsn: lsn,
        });
        planned_spans += chunk as u64;
        proj_cursor += 1;
    }

    let total_jobs = jobs.len();
    println!(
        "=== TrajectDB 1B-Scale Generator: {total_spans} spans across {num_shards} shards ({total_jobs} .tseg segments, {workers} workers) -> {gcs_uri} ==="
    );
    let started = Instant::now();

    let next_job = AtomicUsize::new(0);
    let done_jobs = AtomicUsize::new(0);
    let done_spans = AtomicU64::new(0);
    let total_tseg_bytes = AtomicU64::new(0);
    let shard_entries: Vec<Mutex<Vec<ManifestSegmentEntry>>> =
        (0..num_shards).map(|_| Mutex::new(Vec::new())).collect();
    let global_gt = Mutex::new(ExactGroundTruth {
        target_project_id: "proj_0042".to_string(),
        target_org_id: "org_008".to_string(),
        target_workspace_id: "ws_021".to_string(),
        elephant0_trace_id: elephant_tids[0].0.to_hex(),
        needle_trace_id: needle_tid.to_hex(),
        ..ExactGroundTruth::default()
    });
    let first_err: Mutex<Option<DbError>> = Mutex::new(None);

    let jobs_ref = &jobs;
    let ele_ref = &elephant_tids;
    let shard_entries_ref = &shard_entries;
    let global_gt_ref = &global_gt;
    let first_err_ref = &first_err;
    let clean_base_ref = &clean_base;
    let scratch_ref = &scratch_dir;

    std::thread::scope(|scope| {
        for wid in 0..workers {
            let store_w = Arc::clone(&store);
            let ring_w = ring.clone();
            let next_job_r = &next_job;
            let done_jobs_r = &done_jobs;
            let done_spans_r = &done_spans;
            let total_bytes_r = &total_tseg_bytes;
            scope.spawn(move || {
                let worker_dir = scratch_ref.join(format!("w_{wid}"));
                let _ = fs::create_dir_all(&worker_dir);
                let mut local_gt = ExactGroundTruth::default();
                let mut spans_buf: Vec<Span> = Vec::with_capacity(rows_per_seg);

                loop {
                    if first_err_ref.lock().unwrap().is_some() {
                        break;
                    }
                    let ji = next_job_r.fetch_add(1, Ordering::Relaxed);
                    if ji >= jobs_ref.len() {
                        break;
                    }
                    let job = &jobs_ref[ji];
                    let proj_id = format!("proj_{:04}", job.project_idx);
                    let org_id = format!("org_{:03}", job.org_idx);
                    let ws_id = format!("ws_{:03}", job.workspace_idx);
                    let cust_id = format!("cust_{:04}", job.customer_idx);
                    let is_target_proj = job.project_idx == 42;
                    let is_target_org = job.org_idx == 8;
                    let is_target_ws = job.workspace_idx == 21;

                    spans_buf.clear();
                    let mut normal_rows = job.rows;
                    if job.include_needle {
                        normal_rows -= 42;
                        let mut prev_sid: Option<SpanId> = None;
                        for ni in 0..42u32 {
                            let sid = deterministic_span_id(0xCAFE_0000 + ni as u64);
                            let ts = job.base_ts_ns + (ni as u64) * 25_000_000;
                            let is_err = ni == 41;
                            let cost_m = 2_500u64;
                            let sp = build_span(
                                needle_tid,
                                sid,
                                prev_sid,
                                ts,
                                180 + (ni as u64) * 5,
                                0, // claude-opus-4
                                0, // coding_agent
                                0, // production
                                is_err,
                                600,
                                200,
                                cost_m,
                                ni,
                                &proj_id,
                                &org_id,
                                &ws_id,
                                &cust_id,
                                "needle_agent_step",
                            );
                            prev_sid = Some(sid);
                            spans_buf.push(sp);
                            local_gt.total_spans += 1;
                            if is_err {
                                local_gt.error_spans += 1;
                                if is_target_org {
                                    local_gt.target_org_errors += 1;
                                }
                            }
                            local_gt.total_input_tokens += 600;
                            local_gt.total_output_tokens += 200;
                            local_gt.total_cost_micros += cost_m;
                            local_gt.by_model_spans[0] += 1;
                            local_gt.by_model_cost_micros[0] += cost_m;
                            if is_target_proj {
                                local_gt.target_project_spans += 1;
                                local_gt.target_project_cost_micros += cost_m;
                            }
                            if is_target_org {
                                local_gt.target_org_spans += 1;
                            }
                            if is_target_ws {
                                local_gt.target_workspace_spans += 1;
                            }
                            local_gt.needle_spans += 1;
                        }
                    }

                    // Precompute a small pool of trace IDs belonging strictly to `job.shard_id`
                    // (for normal segments: ~100 spans per trace -> ~2,500 traces per 250K segment!).
                    let num_traces_in_seg = (normal_rows / 100).max(1);
                    let seg_trace_ids: Vec<TraceId> = if let Some(ei) = job.elephant_idx {
                        vec![ele_ref[ei].0]
                    } else {
                        let mut tids = Vec::with_capacity(num_traces_in_seg);
                        let mut cand = (job.shard_id as u64) * 1_000_000_000 + job.segment_id * 100_000;
                        while tids.len() < num_traces_in_seg {
                            let tid = deterministic_trace_id(0x1B00_0000_0000_0000 + job.project_idx as u64, cand);
                            cand += 1;
                            let routed = ring_w
                                .route_span(Some(&tid.to_hex()), None)
                                .map(|s| s.shard_id as usize)
                                .unwrap_or(0);
                            if routed == job.shard_id {
                                tids.push(tid);
                            }
                        }
                        tids
                    };

                    for r in 0..normal_rows {
                        let gseq = job.base_lsn + r as u64;
                        let tid = if job.elephant_idx.is_some() {
                            seg_trace_ids[0]
                        } else {
                            seg_trace_ids[r / 100 % seg_trace_ids.len()]
                        };
                        let sid = deterministic_span_id((job.shard_id as u64) * 1_000_000_000_000 + gseq);
                        let m_idx = (job.project_idx + r) % 6;
                        let a_idx = job.project_idx % 4;
                        let e_idx = r % 3;
                        let is_err = (r % 25) == 0; // exact 4.00% error rate
                        let in_tok = 200u64 + ((r % 16) as u64) * 50;
                        let out_tok = 60u64 + ((r % 8) as u64) * 25;
                        let cost_m = 500u64 + (m_idx as u64) * 300 + ((r % 10) as u64) * 50;
                        let lat_ms = 25u64 + ((r * 17) % 1200) as u64;
                        let ts = job.base_ts_ns + (r as u64) * 200_000;
                        let step = (r % 100) as u32;
                        let name = match a_idx {
                            0 => "coding.tool_exec",
                            1 => "rag.rerank_ctx",
                            2 => "robotics.joint_step",
                            _ => "voice.asr_turn",
                        };
                        let sp = build_span(
                            tid,
                            sid,
                            None,
                            ts,
                            lat_ms,
                            m_idx,
                            a_idx,
                            e_idx,
                            is_err,
                            in_tok,
                            out_tok,
                            cost_m,
                            step,
                            &proj_id,
                            &org_id,
                            &ws_id,
                            &cust_id,
                            name,
                        );
                        spans_buf.push(sp);

                        local_gt.total_spans += 1;
                        if is_err {
                            local_gt.error_spans += 1;
                            if is_target_org {
                                local_gt.target_org_errors += 1;
                            }
                        }
                        local_gt.total_input_tokens += in_tok;
                        local_gt.total_output_tokens += out_tok;
                        local_gt.total_cost_micros += cost_m;
                        local_gt.by_model_spans[m_idx] += 1;
                        local_gt.by_model_cost_micros[m_idx] += cost_m;
                        if is_target_proj {
                            local_gt.target_project_spans += 1;
                            local_gt.target_project_cost_micros += cost_m;
                        }
                        if is_target_org {
                            local_gt.target_org_spans += 1;
                        }
                        if is_target_ws {
                            local_gt.target_workspace_spans += 1;
                        }
                        if job.elephant_idx == Some(0) {
                            local_gt.elephant0_spans += 1;
                            local_gt.elephant0_cost_micros += cost_m;
                            if is_err {
                                local_gt.elephant0_errors += 1;
                            }
                        }
                    }

                    // Write genuine CRC32C-verified `.tseg` locally, stream-upload to GCS, then unlink!
                    let seg_res = (|| -> Result<ManifestSegmentEntry> {
                        let seg = ColumnarSegment::write_without_fst(
                            &worker_dir,
                            job.segment_id,
                            job.base_lsn,
                            job.base_lsn + (spans_buf.len() as u64).saturating_sub(1),
                            &spans_buf,
                        )?;
                        let fname = format!("seg_{:08}.tseg", job.segment_id);
                        let local_path = worker_dir.join(&fname);
                        let bytes = fs::read(&local_path)?;
                        let sz = bytes.len() as u64;
                        let obj_key = if clean_base_ref.is_empty() {
                            format!("shard_{}/segments/{fname}", job.shard_id)
                        } else {
                            format!("{clean_base_ref}/shard_{}/segments/{fname}", job.shard_id)
                        };
                        store_w.put(&obj_key, &bytes)?;
                        let _ = fs::remove_file(&local_path);
                        total_bytes_r.fetch_add(sz, Ordering::Relaxed);
                        Ok(ManifestSegmentEntry {
                            segment_id: job.segment_id,
                            filename: fname,
                            object_key: obj_key,
                            file_size_bytes: sz,
                            row_count: seg.zonemap.row_count as u64,
                            min_start_ns: seg.zonemap.min_start_ns,
                            max_start_ns: seg.zonemap.max_start_ns,
                            min_lsn: seg.zonemap.min_lsn,
                            max_lsn: seg.zonemap.max_lsn,
                        })
                    })();

                    match seg_res {
                        Ok(entry) => {
                            shard_entries_ref[job.shard_id].lock().unwrap().push(entry);
                            let dj = done_jobs_r.fetch_add(1, Ordering::Relaxed) + 1;
                            let ds = done_spans_r.fetch_add(spans_buf.len() as u64, Ordering::Relaxed)
                                + spans_buf.len() as u64;
                            if dj.is_multiple_of(100) || dj == total_jobs {
                                let dt = started.elapsed().as_secs_f64().max(0.001);
                                let gb = total_bytes_r.load(Ordering::Relaxed) as f64 / 1e9;
                                println!(
                                    "[1B-gen] {dj}/{total_jobs} segs | {ds} spans ({:.2}M spans/s) | Cold GCS={gb:.2} GB | {:.1}s",
                                    (ds as f64 / dt) / 1e6,
                                    dt
                                );
                            }
                        }
                        Err(e) => {
                            let mut eg = first_err_ref.lock().unwrap();
                            if eg.is_none() {
                                *eg = Some(e);
                            }
                            break;
                        }
                    }
                }
                global_gt_ref.lock().unwrap().merge(&local_gt);
                let _ = fs::remove_dir_all(&worker_dir);
            });
        }
    });

    if let Some(e) = first_err.into_inner().unwrap() {
        return Err(e);
    }

    // Commit atomic Iceberg-style ObjectStoreManifest per shard!
    for (sid, mtx) in shard_entries.into_iter().enumerate() {
        let mut entries = mtx.into_inner().unwrap();
        entries.sort_by_key(|e| e.segment_id);
        let max_lsn = entries.iter().map(|e| e.max_lsn).max().unwrap_or(0);
        let shard_prefix = if clean_base.is_empty() {
            format!("shard_{sid}")
        } else {
            format!("{clean_base}/shard_{sid}")
        };
        let catalog = ManifestCatalog::new(Arc::clone(&store), &shard_prefix);
        let committed = catalog.append_segments_cas(
            &format!("bench-1b-shard-{sid}"),
            &entries,
            max_lsn,
            8,
        )?;
        println!(
            "[1B-gen] shard_{sid} committed manifest epoch={} (inline={}, sub_manifests={})",
            committed.epoch,
            committed.segments.len(),
            committed.segment_list_refs.len()
        );
    }

    let elapsed_secs = started.elapsed().as_secs_f64();
    let total_bytes = total_tseg_bytes.load(Ordering::Relaxed);
    let gt = global_gt.into_inner().unwrap();
    // Conservative raw JSON metadata-only size (~440 B/span for the fields written above)
    let raw_meta_json_bytes = gt.total_spans.saturating_mul(440);
    let mut out = BTreeMap::new();
    out.insert("total_spans".into(), JsonValue::Int(gt.total_spans as i64));
    out.insert("num_shards".into(), JsonValue::Int(num_shards as i64));
    out.insert("total_segments".into(), JsonValue::Int(total_jobs as i64));
    out.insert("cold_gcs_tseg_bytes".into(), JsonValue::Int(total_bytes as i64));
    out.insert("bytes_per_span".into(), JsonValue::Float(total_bytes as f64 / gt.total_spans.max(1) as f64));
    out.insert("raw_meta_json_bytes".into(), JsonValue::Int(raw_meta_json_bytes as i64));
    out.insert("compression_vs_raw_meta".into(), JsonValue::Float(raw_meta_json_bytes as f64 / total_bytes.max(1) as f64));
    out.insert("build_elapsed_secs".into(), JsonValue::Float(elapsed_secs));
    out.insert("build_spans_per_sec".into(), JsonValue::Float(gt.total_spans as f64 / elapsed_secs.max(0.001)));
    out.insert("error_spans".into(), JsonValue::Int(gt.error_spans as i64));
    out.insert("total_input_tokens".into(), JsonValue::Int(gt.total_input_tokens as i64));
    out.insert("total_output_tokens".into(), JsonValue::Int(gt.total_output_tokens as i64));
    out.insert("total_cost_usd".into(), JsonValue::Float(gt.total_cost_micros as f64 / 1_000_000.0));
    out.insert("target_project_id".into(), JsonValue::String(gt.target_project_id));
    out.insert("target_project_spans".into(), JsonValue::Int(gt.target_project_spans as i64));
    out.insert("target_project_cost_usd".into(), JsonValue::Float(gt.target_project_cost_micros as f64 / 1_000_000.0));
    out.insert("target_org_id".into(), JsonValue::String(gt.target_org_id));
    out.insert("target_org_spans".into(), JsonValue::Int(gt.target_org_spans as i64));
    out.insert("target_org_errors".into(), JsonValue::Int(gt.target_org_errors as i64));
    out.insert("target_workspace_id".into(), JsonValue::String(gt.target_workspace_id));
    out.insert("target_workspace_spans".into(), JsonValue::Int(gt.target_workspace_spans as i64));
    out.insert("elephant0_trace_id".into(), JsonValue::String(gt.elephant0_trace_id));
    out.insert("elephant0_spans".into(), JsonValue::Int(gt.elephant0_spans as i64));
    out.insert("elephant0_errors".into(), JsonValue::Int(gt.elephant0_errors as i64));
    out.insert("elephant0_cost_usd".into(), JsonValue::Float(gt.elephant0_cost_micros as f64 / 1_000_000.0));
    out.insert("needle_trace_id".into(), JsonValue::String(gt.needle_trace_id));
    out.insert("needle_spans".into(), JsonValue::Int(gt.needle_spans as i64));
    let mut by_m = BTreeMap::new();
    for (i, model_name) in MODELS.iter().enumerate() {
        let mut mm = BTreeMap::new();
        mm.insert("spans".into(), JsonValue::Int(gt.by_model_spans[i] as i64));
        mm.insert("cost_usd".into(), JsonValue::Float(gt.by_model_cost_micros[i] as f64 / 1_000_000.0));
        by_m.insert((*model_name).to_string(), JsonValue::Object(mm));
    }
    out.insert("by_model".into(), JsonValue::Object(by_m));

    if let Some(p) = out_json.parent()
        && !p.as_os_str().is_empty()
    {
        fs::create_dir_all(p)?;
    }
    fs::write(&out_json, format!("{}\n", JsonValue::Object(out).to_canonical_string()))?;
    let _ = fs::remove_dir_all(&scratch_dir);
    println!(
        "=== DONE: {} spans in {:.1}s ({:.2}M spans/s), Cold GCS={:.2} GB ({:.1} B/span), ground truth -> {} ===",
        gt.total_spans,
        elapsed_secs,
        (gt.total_spans as f64 / elapsed_secs.max(0.001)) / 1e6,
        total_bytes as f64 / 1e9,
        total_bytes as f64 / gt.total_spans.max(1) as f64,
        out_json.display()
    );
    Ok(())
}
