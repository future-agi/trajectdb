//! Reproducible Release Benchmark for TrajectDB v1.9.0 Track 4:
//! Zero-Copy `ShmTensorRing` + `DLPack v1.0` vs Apache Arrow IPC Copy vs Parquet Copy vs JSON/NDJSON ETL.
//!
//! Workloads:
//! 1. **100,000 RLVR Rollouts × 256 Tokens** (`token_ids: [B, 256] i64`, `attention_mask: [B, 256] u8`,
//!    `rewards: [B] f32`, `advantages: [B] f32`, `prompt_group_ids: [B] u64`, GRPO advantage normalized).
//! 2. **10,000 VLA/FSD Robotics Frames** (`camera_rgb: [B, 24, 24, 3] u8`, `lidar_xyz: [B, 256, 3] f32`,
//!    `proprio_state: [B, 32] f32`, `action_chunk: [B, 16, 7] f32`).
//!
//! Run:
//!   `cargo run --locked --release --example bench_dlpack_feeder`

use std::env;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use arrow_array::array::{BinaryArray, UInt64Array};
use bytes::Bytes;
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::crc32c::crc32c_append;
use trajectdb::storage::dlpack_feeder::{
    compute_grpo_group_advantages, FeederConfig, PackedRlvrBatch, PackedVlaBatch, RlvrRollout,
    ShmRingConfig, ShmTensorConsumer, ShmTensorProducer, SplitMix64, TrainingFeeder,
    VlaRoboticsFrame,
};

struct BenchParams {
    rlvr_count: usize,
    rlvr_seq_len: usize,
    rlvr_batch: usize,
    vla_count: usize,
    vla_batch: usize,
}

impl Default for BenchParams {
    fn default() -> Self {
        Self {
            rlvr_count: 100_000,
            rlvr_seq_len: 256,
            rlvr_batch: 256,
            vla_count: 10_000,
            vla_batch: 64,
        }
    }
}

fn parse_args() -> BenchParams {
    let mut p = BenchParams::default();
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rlvr-count" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse() {
                    p.rlvr_count = v;
                }
            }
            "--rlvr-seq-len" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse() {
                    p.rlvr_seq_len = v;
                }
            }
            "--rlvr-batch" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse() {
                    p.rlvr_batch = v;
                }
            }
            "--vla-count" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse() {
                    p.vla_count = v;
                }
            }
            "--vla-batch" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse() {
                    p.vla_batch = v;
                }
            }
            _ => {}
        }
        i += 1;
    }
    p
}

#[derive(Debug, Clone)]
struct PipelineMetrics {
    name: &'static str,
    elapsed_secs: f64,
    batches: usize,
    items: usize,
    raw_bytes: u64,
    avg_us: f64,
    p50_us: f64,
    p99_us: f64,
    parity_crc: u32,
}

impl PipelineMetrics {
    fn from_latencies(
        name: &'static str,
        elapsed: Duration,
        items: usize,
        raw_bytes: u64,
        mut batch_latencies_us: Vec<f64>,
        parity_crc: u32,
    ) -> Self {
        let batches = batch_latencies_us.len().max(1);
        batch_latencies_us.sort_by(|a, b| a.total_cmp(b));
        let sum: f64 = batch_latencies_us.iter().sum();
        let avg_us = sum / (batches as f64);
        let p50_us = batch_latencies_us[batches / 2];
        let p99_idx = ((batches as f64) * 0.99).floor() as usize;
        let p99_us = batch_latencies_us[p99_idx.min(batches - 1)];
        Self {
            name,
            elapsed_secs: elapsed.as_secs_f64().max(1e-9),
            batches,
            items,
            raw_bytes,
            avg_us,
            p50_us,
            p99_us,
            parity_crc,
        }
    }

    fn batches_per_sec(&self) -> f64 {
        (self.batches as f64) / self.elapsed_secs
    }

    fn items_per_sec(&self) -> f64 {
        (self.items as f64) / self.elapsed_secs
    }

    fn gb_per_sec(&self) -> f64 {
        (self.raw_bytes as f64) / (1024.0 * 1024.0 * 1024.0) / self.elapsed_secs
    }
}

fn digest_rlvr_slices(
    acc: u32,
    toks: &[u8],
    mask: &[u8],
    rew: &[u8],
    adv: &[u8],
    grp: &[u8],
) -> u32 {
    let mut c = crc32c_append(acc, toks);
    c = crc32c_append(c, mask);
    c = crc32c_append(c, rew);
    c = crc32c_append(c, adv);
    crc32c_append(c, grp)
}

fn digest_vla_slices(
    acc: u32,
    cam: &[u8],
    lidar: &[u8],
    proprio: &[u8],
    action: &[u8],
) -> u32 {
    let mut c = crc32c_append(acc, cam);
    c = crc32c_append(c, lidar);
    c = crc32c_append(c, proprio);
    crc32c_append(c, action)
}

fn generate_rlvr_batches(count: usize, seq_len: usize, batch_size: usize) -> (Vec<PackedRlvrBatch>, u64) {
    let mut rng = SplitMix64::new(0x1900_4444_AAAA_0001);
    let mut rollouts = Vec::with_capacity(count);
    for i in 0..count {
        let mut token_ids = Vec::with_capacity(seq_len);
        let mut attention_mask = Vec::with_capacity(seq_len);
        // Realistic sequence lengths between 192..=seq_len
        let active_len = seq_len.saturating_sub((rng.next_u64() as usize) % (seq_len / 4).max(1));
        for t in 0..active_len {
            token_ids.push(((rng.next_u64() % 128_000) as i64) + 1 + (t as i64 & 7));
            attention_mask.push(1u8);
        }
        let reward = ((i % 5) as f32) * 0.25;
        rollouts.push(RlvrRollout {
            rollout_id: i as u64,
            prompt_group_id: (i / 8) as u64,
            token_ids,
            attention_mask,
            rewards: vec![reward],
            advantages: Vec::new(),
        });
    }
    compute_grpo_group_advantages(&mut rollouts, 1e-6);

    let mut cfg = FeederConfig::new(0, 1, 0xCAFE_1900, batch_size);
    cfg.max_seq_len = Some(seq_len);
    let feeder = TrainingFeeder::new(cfg).unwrap();
    let batches = feeder.pack_rlvr_epoch(&rollouts, 0).unwrap();
    let raw_bytes: u64 = batches
        .iter()
        .map(|b| {
            (b.token_ids.len()
                + b.attention_mask.len()
                + b.rewards.len()
                + b.advantages.len()
                + b.prompt_group_ids.len()) as u64
        })
        .sum();
    (batches, raw_bytes)
}

fn generate_vla_batches(count: usize, batch_size: usize) -> (Vec<PackedVlaBatch>, u64) {
    const CAM_H: usize = 24;
    const CAM_W: usize = 24;
    const CAM_C: usize = 3;
    const LIDAR_PTS: usize = 256;
    const LIDAR_DIM: usize = 3;
    const PROPRIO_DIM: usize = 32;
    const ACT_H: usize = 16;
    const ACT_D: usize = 7;

    let mut rng = SplitMix64::new(0x1900_4444_BBBB_0002);
    let mut frames = Vec::with_capacity(count);
    for i in 0..count {
        let seed_byte = (rng.next_u64() & 0xFF) as u8;
        let mut cam = vec![0u8; CAM_H * CAM_W * CAM_C];
        for (px, slot) in cam.iter_mut().enumerate() {
            *slot = seed_byte.wrapping_add((px as u8).wrapping_mul(13));
        }
        let mut lidar = vec![0.0f32; LIDAR_PTS * LIDAR_DIM];
        for (k, v) in lidar.iter_mut().enumerate() {
            // Exact finite decimal-friendly f32 values for 100% bit-exact JSON roundtrip parity
            *v = (((i + k) % 2000) as f32 - 1000.0) * 0.125;
        }
        let proprio: Vec<f32> = (0..PROPRIO_DIM)
            .map(|j| (((i + j) % 256) as f32 - 128.0) * 0.0625)
            .collect();
        let action: Vec<f32> = (0..(ACT_H * ACT_D))
            .map(|a| (((i + a) % 128) as f32 - 64.0) * 0.03125)
            .collect();

        frames.push(VlaRoboticsFrame {
            frame_id: i as u64,
            timestamp_ns: 1_700_000_000_000 + (i as u64) * 33_333_333,
            camera_height: CAM_H,
            camera_width: CAM_W,
            camera_channels: CAM_C,
            camera_rgb: cam,
            lidar_xyz: lidar,
            lidar_point_dim: LIDAR_DIM,
            proprio_state: proprio,
            action_chunk: action,
            action_horizon: ACT_H,
            action_dim: ACT_D,
        });
    }

    let feeder = TrainingFeeder::new(FeederConfig::new(0, 1, 0xBEEF_1900, batch_size)).unwrap();
    let batches = feeder.pack_vla_epoch(&frames, 0).unwrap();
    let raw_bytes: u64 = batches
        .iter()
        .map(|b| {
            (b.camera_rgb.len()
                + b.lidar_xyz.len()
                + b.proprio_state.len()
                + b.action_chunk.len()) as u64
        })
        .sum();
    (batches, raw_bytes)
}

fn bench_rlvr_shm_dlpack(
    batches: Arc<Vec<PackedRlvrBatch>>,
    items: usize,
    raw_bytes: u64,
    ring_path: &PathBuf,
    enable_crc32c: bool,
    label: &'static str,
) -> PipelineMetrics {
    let max_slot_payload = batches
        .iter()
        .map(|b| {
            b.token_ids.len()
                + b.attention_mask.len()
                + b.rewards.len()
                + b.advantages.len()
                + b.prompt_group_ids.len()
                + 2048
        })
        .max()
        .unwrap_or(65_536);

    const RING_SLOTS: usize = 8;
    let mut cfg = ShmRingConfig::new(RING_SLOTS, max_slot_payload);
    cfg.enable_crc32c = enable_crc32c;
    let mut prod = ShmTensorProducer::create(ring_path, cfg).unwrap();
    let mut cons = ShmTensorConsumer::open(ring_path).unwrap();
    let base = cons.base_addr();
    let end = base + cons.mapping_len();

    // Pre-fault APFS/OS mmap pages with one ring cycle (steady-state training loop warmup).
    if let Some(first) = batches.first() {
        for _ in 0..RING_SLOTS {
            prod.push_rlvr_batch(first, Duration::from_secs(10)).unwrap();
            let b = cons.pop_batch(Duration::from_secs(10)).unwrap().unwrap();
            drop(b);
        }
    }

    let prod_batches = Arc::clone(&batches);
    let t0 = Instant::now();
    let prod_thread = thread::spawn(move || {
        for b in prod_batches.iter() {
            prod.push_rlvr_batch(b, Duration::from_secs(30)).unwrap();
        }
        prod.close();
    });

    let mut latencies = Vec::with_capacity(batches.len());
    let mut parity_crc = 0u32;
    loop {
        let bt = Instant::now();
        let Some(batch) = cons.pop_batch(Duration::from_secs(30)).unwrap() else {
            break;
        };
        let t_tok = batch.get("token_ids").unwrap();
        let t_mask = batch.get("attention_mask").unwrap();
        let t_rew = batch.get("rewards").unwrap();
        let t_adv = batch.get("advantages").unwrap();
        let t_grp = batch.get("prompt_group_ids").unwrap();
        debug_assert!((t_tok.data_ptr() as usize) >= base && (t_tok.data_ptr() as usize) < end);

        parity_crc = digest_rlvr_slices(
            parity_crc,
            t_tok.as_bytes(),
            t_mask.as_bytes(),
            t_rew.as_bytes(),
            t_adv.as_bytes(),
            t_grp.as_bytes(),
        );
        drop(batch);
        latencies.push(bt.elapsed().as_secs_f64() * 1e6);
    }
    let elapsed = t0.elapsed();
    prod_thread.join().unwrap();
    let _ = fs::remove_file(ring_path);

    PipelineMetrics::from_latencies(label, elapsed, items, raw_bytes, latencies, parity_crc)
}

fn bench_rlvr_arrow_ipc(
    batches: &[PackedRlvrBatch],
    items: usize,
    raw_bytes: u64,
) -> PipelineMetrics {
    let mut latencies = Vec::with_capacity(batches.len());
    let mut parity_crc = 0u32;
    let t0 = Instant::now();
    for b in batches {
        let bt = Instant::now();
        let wire = b.to_arrow_ipc().unwrap();
        let decoded = PackedRlvrBatch::from_arrow_ipc(&wire).unwrap();
        parity_crc = digest_rlvr_slices(
            parity_crc,
            decoded.token_ids.as_slice(),
            decoded.attention_mask.as_slice(),
            decoded.rewards.as_slice(),
            decoded.advantages.as_slice(),
            decoded.prompt_group_ids.as_slice(),
        );
        latencies.push(bt.elapsed().as_secs_f64() * 1e6);
    }
    PipelineMetrics::from_latencies(
        "Apache Arrow IPC Copy ETL",
        t0.elapsed(),
        items,
        raw_bytes,
        latencies,
        parity_crc,
    )
}

fn bench_rlvr_parquet_copy(
    batches: &[PackedRlvrBatch],
    items: usize,
    raw_bytes: u64,
) -> PipelineMetrics {
    let props = WriterProperties::builder()
        .set_compression(Compression::UNCOMPRESSED)
        .build();
    let mut latencies = Vec::with_capacity(batches.len());
    let mut parity_crc = 0u32;
    let t0 = Instant::now();
    for b in batches {
        let bt = Instant::now();
        let rb = b.to_arrow_record_batch().unwrap();
        let mut buf = Vec::new();
        {
            let mut writer = ArrowWriter::try_new(&mut buf, rb.schema(), Some(props.clone())).unwrap();
            writer.write(&rb).unwrap();
            writer.close().unwrap();
        }
        let mut reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(buf))
            .unwrap()
            .build()
            .unwrap();
        let rb_dec = reader.next().unwrap().unwrap();
        let rows = rb_dec.num_rows();
        let tok_col = rb_dec.column(0).as_any().downcast_ref::<BinaryArray>().unwrap();
        let mask_col = rb_dec.column(1).as_any().downcast_ref::<BinaryArray>().unwrap();
        let rew_col = rb_dec.column(2).as_any().downcast_ref::<BinaryArray>().unwrap();
        let adv_col = rb_dec.column(3).as_any().downcast_ref::<BinaryArray>().unwrap();
        let grp_col = rb_dec.column(4).as_any().downcast_ref::<UInt64Array>().unwrap();

        let mut out_toks = Vec::with_capacity(b.token_ids.len());
        let mut out_mask = Vec::with_capacity(b.attention_mask.len());
        let mut out_rew = Vec::with_capacity(b.rewards.len());
        let mut out_adv = Vec::with_capacity(b.advantages.len());
        let mut out_grp = Vec::with_capacity(rows);
        for row in 0..rows {
            out_toks.extend_from_slice(tok_col.value(row));
            out_mask.extend_from_slice(mask_col.value(row));
            out_rew.extend_from_slice(rew_col.value(row));
            out_adv.extend_from_slice(adv_col.value(row));
            out_grp.push(grp_col.value(row));
        }
        // SAFETY: Reinterpret contiguous native u64 slice as bytes for parity CRC.
        let grp_bytes = unsafe {
            std::slice::from_raw_parts(
                out_grp.as_ptr() as *const u8,
                std::mem::size_of_val(out_grp.as_slice()),
            )
        };
        parity_crc = digest_rlvr_slices(
            parity_crc,
            &out_toks,
            &out_mask,
            &out_rew,
            &out_adv,
            grp_bytes,
        );
        latencies.push(bt.elapsed().as_secs_f64() * 1e6);
    }
    PipelineMetrics::from_latencies(
        "Parquet / Arrow Copy ETL",
        t0.elapsed(),
        items,
        raw_bytes,
        latencies,
        parity_crc,
    )
}

fn bench_rlvr_ndjson_etl(
    batches: &[PackedRlvrBatch],
    items: usize,
    raw_bytes: u64,
) -> PipelineMetrics {
    let mut latencies = Vec::with_capacity(batches.len());
    let mut parity_crc = 0u32;
    let mut ndjson_buf = String::with_capacity(1024 * 1024);
    let t0 = Instant::now();

    for b in batches {
        let bt = Instant::now();
        ndjson_buf.clear();
        let toks = b.token_ids.as_i64_slice().unwrap();
        let mask = b.attention_mask.as_slice();
        let rew = b.rewards.as_f32_slice().unwrap();
        let adv = b.advantages.as_f32_slice().unwrap();
        let grp = b.prompt_group_ids.as_u64_slice().unwrap();

        // Serialize batch to NDJSON (1 JSON object per rollout)
        for row in 0..b.batch_size {
            let base = row * b.seq_len;
            ndjson_buf.push_str("{\"g\":");
            let _ = write!(ndjson_buf, "{}", grp[row]);
            ndjson_buf.push_str(",\"r\":");
            let _ = write!(ndjson_buf, "{}", rew[row]);
            ndjson_buf.push_str(",\"a\":");
            let _ = write!(ndjson_buf, "{}", adv[row]);
            ndjson_buf.push_str(",\"t\":[");
            for c in 0..b.seq_len {
                if c > 0 {
                    ndjson_buf.push(',');
                }
                let _ = write!(ndjson_buf, "{}", toks[base + c]);
            }
            ndjson_buf.push_str("],\"m\":[");
            for c in 0..b.seq_len {
                if c > 0 {
                    ndjson_buf.push(',');
                }
                let _ = write!(ndjson_buf, "{}", mask[base + c]);
            }
            ndjson_buf.push_str("]}\n");
        }

        // Parse NDJSON back into contiguous typed buffers
        let mut out_toks = Vec::with_capacity(b.batch_size * b.seq_len);
        let mut out_mask = Vec::with_capacity(b.batch_size * b.seq_len);
        let mut out_rew = Vec::with_capacity(b.batch_size);
        let mut out_adv = Vec::with_capacity(b.batch_size);
        let mut out_grp = Vec::with_capacity(b.batch_size);

        for line in ndjson_buf.lines() {
            let JsonValue::Object(map) = json::parse(line).unwrap() else {
                panic!("expected JSON object");
            };
            out_grp.push(map.get("g").and_then(|v| v.as_u64()).unwrap());
            out_rew.push(map.get("r").and_then(|v| v.as_f64()).unwrap() as f32);
            out_adv.push(map.get("a").and_then(|v| v.as_f64()).unwrap() as f32);
            if let Some(JsonValue::Array(arr)) = map.get("t") {
                for v in arr {
                    out_toks.push(v.as_i64().unwrap());
                }
            }
            if let Some(JsonValue::Array(arr)) = map.get("m") {
                for v in arr {
                    out_mask.push(v.as_u64().unwrap() as u8);
                }
            }
        }

        // SAFETY: Reinterpret contiguous native slices as bytes for parity CRC.
        unsafe {
            let t_b = std::slice::from_raw_parts(
                out_toks.as_ptr() as *const u8,
                std::mem::size_of_val(out_toks.as_slice()),
            );
            let r_b = std::slice::from_raw_parts(
                out_rew.as_ptr() as *const u8,
                std::mem::size_of_val(out_rew.as_slice()),
            );
            let a_b = std::slice::from_raw_parts(
                out_adv.as_ptr() as *const u8,
                std::mem::size_of_val(out_adv.as_slice()),
            );
            let g_b = std::slice::from_raw_parts(
                out_grp.as_ptr() as *const u8,
                std::mem::size_of_val(out_grp.as_slice()),
            );
            parity_crc = digest_rlvr_slices(parity_crc, t_b, &out_mask, r_b, a_b, g_b);
        }
        latencies.push(bt.elapsed().as_secs_f64() * 1e6);
    }

    PipelineMetrics::from_latencies(
        "JSON / NDJSON ETL (serialize + parse)",
        t0.elapsed(),
        items,
        raw_bytes,
        latencies,
        parity_crc,
    )
}

fn bench_vla_shm_dlpack(
    batches: Arc<Vec<PackedVlaBatch>>,
    items: usize,
    raw_bytes: u64,
    ring_path: &PathBuf,
    enable_crc32c: bool,
    label: &'static str,
) -> PipelineMetrics {
    let max_slot_payload = batches
        .iter()
        .map(|b| {
            b.camera_rgb.len()
                + b.lidar_xyz.len()
                + b.proprio_state.len()
                + b.action_chunk.len()
                + 2048
        })
        .max()
        .unwrap_or(1024 * 1024);

    const RING_SLOTS: usize = 8;
    let mut cfg = ShmRingConfig::new(RING_SLOTS, max_slot_payload);
    cfg.enable_crc32c = enable_crc32c;
    let mut prod = ShmTensorProducer::create(ring_path, cfg).unwrap();
    let mut cons = ShmTensorConsumer::open(ring_path).unwrap();
    let base = cons.base_addr();
    let end = base + cons.mapping_len();

    // Pre-fault APFS/OS mmap pages with one ring cycle (steady-state training loop warmup).
    if let Some(first) = batches.first() {
        for _ in 0..RING_SLOTS {
            prod.push_multimodal_batch(first, Duration::from_secs(10))
                .unwrap();
            let b = cons.pop_batch(Duration::from_secs(10)).unwrap().unwrap();
            drop(b);
        }
    }

    let prod_batches = Arc::clone(&batches);
    let t0 = Instant::now();
    let prod_thread = thread::spawn(move || {
        for b in prod_batches.iter() {
            prod.push_multimodal_batch(b, Duration::from_secs(30)).unwrap();
        }
        prod.close();
    });

    let mut latencies = Vec::with_capacity(batches.len());
    let mut parity_crc = 0u32;
    loop {
        let bt = Instant::now();
        let Some(batch) = cons.pop_batch(Duration::from_secs(30)).unwrap() else {
            break;
        };
        let cam = batch.get("camera_rgb").unwrap();
        let lidar = batch.get("lidar_xyz").unwrap();
        let proprio = batch.get("proprio_state").unwrap();
        let action = batch.get("action_chunk").unwrap();
        debug_assert!((cam.data_ptr() as usize) >= base && (cam.data_ptr() as usize) < end);

        parity_crc = digest_vla_slices(
            parity_crc,
            cam.as_bytes(),
            lidar.as_bytes(),
            proprio.as_bytes(),
            action.as_bytes(),
        );
        drop(batch);
        latencies.push(bt.elapsed().as_secs_f64() * 1e6);
    }
    let elapsed = t0.elapsed();
    prod_thread.join().unwrap();
    let _ = fs::remove_file(ring_path);

    PipelineMetrics::from_latencies(label, elapsed, items, raw_bytes, latencies, parity_crc)
}

fn bench_vla_arrow_ipc(
    batches: &[PackedVlaBatch],
    items: usize,
    raw_bytes: u64,
) -> PipelineMetrics {
    let mut latencies = Vec::with_capacity(batches.len());
    let mut parity_crc = 0u32;
    let t0 = Instant::now();
    for b in batches {
        let bt = Instant::now();
        let wire = b.to_arrow_ipc().unwrap();
        let dec = PackedVlaBatch::from_arrow_ipc(&wire).unwrap();
        parity_crc = digest_vla_slices(
            parity_crc,
            dec.camera_rgb.as_slice(),
            dec.lidar_xyz.as_slice(),
            dec.proprio_state.as_slice(),
            dec.action_chunk.as_slice(),
        );
        latencies.push(bt.elapsed().as_secs_f64() * 1e6);
    }
    PipelineMetrics::from_latencies(
        "Apache Arrow IPC Copy ETL",
        t0.elapsed(),
        items,
        raw_bytes,
        latencies,
        parity_crc,
    )
}

fn bench_vla_parquet_copy(
    batches: &[PackedVlaBatch],
    items: usize,
    raw_bytes: u64,
) -> PipelineMetrics {
    let props = WriterProperties::builder()
        .set_compression(Compression::UNCOMPRESSED)
        .build();
    let mut latencies = Vec::with_capacity(batches.len());
    let mut parity_crc = 0u32;
    let t0 = Instant::now();
    for b in batches {
        let bt = Instant::now();
        let rb = b.to_arrow_record_batch().unwrap();
        let mut buf = Vec::new();
        {
            let mut writer = ArrowWriter::try_new(&mut buf, rb.schema(), Some(props.clone())).unwrap();
            writer.write(&rb).unwrap();
            writer.close().unwrap();
        }
        let mut reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(buf))
            .unwrap()
            .build()
            .unwrap();
        let rb_dec = reader.next().unwrap().unwrap();
        let rows = rb_dec.num_rows();
        let cam_col = rb_dec.column(0).as_any().downcast_ref::<BinaryArray>().unwrap();
        let lidar_col = rb_dec.column(1).as_any().downcast_ref::<BinaryArray>().unwrap();
        let proprio_col = rb_dec.column(2).as_any().downcast_ref::<BinaryArray>().unwrap();
        let action_col = rb_dec.column(3).as_any().downcast_ref::<BinaryArray>().unwrap();

        let mut out_cam = Vec::with_capacity(b.camera_rgb.len());
        let mut out_lidar = Vec::with_capacity(b.lidar_xyz.len());
        let mut out_proprio = Vec::with_capacity(b.proprio_state.len());
        let mut out_action = Vec::with_capacity(b.action_chunk.len());
        for row in 0..rows {
            out_cam.extend_from_slice(cam_col.value(row));
            out_lidar.extend_from_slice(lidar_col.value(row));
            out_proprio.extend_from_slice(proprio_col.value(row));
            out_action.extend_from_slice(action_col.value(row));
        }
        parity_crc = digest_vla_slices(
            parity_crc,
            &out_cam,
            &out_lidar,
            &out_proprio,
            &out_action,
        );
        latencies.push(bt.elapsed().as_secs_f64() * 1e6);
    }
    PipelineMetrics::from_latencies(
        "Parquet / Arrow Copy ETL",
        t0.elapsed(),
        items,
        raw_bytes,
        latencies,
        parity_crc,
    )
}

fn bench_vla_ndjson_etl(
    batches: &[PackedVlaBatch],
    items: usize,
    raw_bytes: u64,
) -> PipelineMetrics {
    let mut latencies = Vec::with_capacity(batches.len());
    let mut parity_crc = 0u32;
    let mut ndjson_buf = String::with_capacity(2 * 1024 * 1024);
    let t0 = Instant::now();

    for b in batches {
        let bt = Instant::now();
        ndjson_buf.clear();
        let cam_stride = b.camera_shape[0] * b.camera_shape[1] * b.camera_shape[2];
        let lidar_stride = b.max_lidar_points * b.lidar_point_dim;
        let proprio_stride = b.proprio_dim;
        let action_stride = b.action_horizon * b.action_dim;

        let cam_all = b.camera_rgb.as_slice();
        let lidar_all = b.lidar_xyz.as_f32_slice().unwrap();
        let proprio_all = b.proprio_state.as_f32_slice().unwrap();
        let action_all = b.action_chunk.as_f32_slice().unwrap();

        for row in 0..b.batch_size {
            ndjson_buf.push_str("{\"c\":[");
            let c_row = &cam_all[row * cam_stride..(row + 1) * cam_stride];
            for (k, &v) in c_row.iter().enumerate() {
                if k > 0 {
                    ndjson_buf.push(',');
                }
                let _ = write!(ndjson_buf, "{v}");
            }
            ndjson_buf.push_str("],\"l\":[");
            let l_row = &lidar_all[row * lidar_stride..(row + 1) * lidar_stride];
            for (k, &v) in l_row.iter().enumerate() {
                if k > 0 {
                    ndjson_buf.push(',');
                }
                let _ = write!(ndjson_buf, "{v}");
            }
            ndjson_buf.push_str("],\"p\":[");
            let p_row = &proprio_all[row * proprio_stride..(row + 1) * proprio_stride];
            for (k, &v) in p_row.iter().enumerate() {
                if k > 0 {
                    ndjson_buf.push(',');
                }
                let _ = write!(ndjson_buf, "{v}");
            }
            ndjson_buf.push_str("],\"a\":[");
            let a_row = &action_all[row * action_stride..(row + 1) * action_stride];
            for (k, &v) in a_row.iter().enumerate() {
                if k > 0 {
                    ndjson_buf.push(',');
                }
                let _ = write!(ndjson_buf, "{v}");
            }
            ndjson_buf.push_str("]}\n");
        }

        let mut out_cam = Vec::with_capacity(b.batch_size * cam_stride);
        let mut out_lidar = Vec::with_capacity(b.batch_size * lidar_stride);
        let mut out_proprio = Vec::with_capacity(b.batch_size * proprio_stride);
        let mut out_action = Vec::with_capacity(b.batch_size * action_stride);

        for line in ndjson_buf.lines() {
            let JsonValue::Object(map) = json::parse(line).unwrap() else {
                panic!("expected VLA JSON object");
            };
            if let Some(JsonValue::Array(arr)) = map.get("c") {
                for v in arr {
                    out_cam.push(v.as_u64().unwrap() as u8);
                }
            }
            if let Some(JsonValue::Array(arr)) = map.get("l") {
                for v in arr {
                    out_lidar.push(v.as_f64().unwrap() as f32);
                }
            }
            if let Some(JsonValue::Array(arr)) = map.get("p") {
                for v in arr {
                    out_proprio.push(v.as_f64().unwrap() as f32);
                }
            }
            if let Some(JsonValue::Array(arr)) = map.get("a") {
                for v in arr {
                    out_action.push(v.as_f64().unwrap() as f32);
                }
            }
        }

        // SAFETY: Reinterpret contiguous native f32 buffers as bytes for CRC parity check.
        unsafe {
            let l_b = std::slice::from_raw_parts(
                out_lidar.as_ptr() as *const u8,
                std::mem::size_of_val(out_lidar.as_slice()),
            );
            let p_b = std::slice::from_raw_parts(
                out_proprio.as_ptr() as *const u8,
                std::mem::size_of_val(out_proprio.as_slice()),
            );
            let a_b = std::slice::from_raw_parts(
                out_action.as_ptr() as *const u8,
                std::mem::size_of_val(out_action.as_slice()),
            );
            parity_crc = digest_vla_slices(parity_crc, &out_cam, l_b, p_b, a_b);
        }
        latencies.push(bt.elapsed().as_secs_f64() * 1e6);
    }

    PipelineMetrics::from_latencies(
        "JSON / NDJSON ETL (serialize + parse)",
        t0.elapsed(),
        items,
        raw_bytes,
        latencies,
        parity_crc,
    )
}

fn print_table(title: &str, item_label: &str, results: &[PipelineMetrics]) {
    println!("\n==========================================================================================================");
    println!("  {title}");
    println!("==========================================================================================================");
    println!(
        "{:<40} | {:>10} | {:>12} | {:>8} | {:>10} | {:>10} | {:>10}",
        "Pipeline",
        "batches/s",
        format!("{item_label}/s"),
        "GB/s",
        "avg us/b",
        "p99 us/b",
        "CRC32C"
    );
    println!("{}", "-".repeat(114));
    let expected_crc = results[0].parity_crc;
    for m in results {
        assert_eq!(
            m.parity_crc, expected_crc,
            "PARITY MISMATCH in {}: got 0x{:08x}, expected 0x{:08x}",
            m.name, m.parity_crc, expected_crc
        );
        println!(
            "{:<40} | {:>10.1} | {:>12.0} | {:>8.2} | {:>10.1} | {:>10.1} | 0x{:08x}",
            m.name,
            m.batches_per_sec(),
            m.items_per_sec(),
            m.gb_per_sec(),
            m.avg_us,
            m.p99_us,
            m.parity_crc
        );
    }
    let dlpack = &results[0];
    let arrow = &results[2];
    let parquet = &results[3];
    let ndjson = &results[4];
    println!("{}", "-".repeat(114));
    println!(
        "  100% Bit-Exact Parity: PASS (all {} pipelines CRC32C = 0x{expected_crc:08x}) | p50 DLPack = {:.1} us/batch",
        results.len(),
        dlpack.p50_us
    );
    println!(
        "  Zero-Copy ShmTensorRing + DLPack Speedup: {:.2}x vs Arrow IPC | {:.2}x vs Parquet/Arrow | {:.2}x vs JSON/NDJSON",
        dlpack.gb_per_sec() / arrow.gb_per_sec(),
        dlpack.gb_per_sec() / parquet.gb_per_sec(),
        dlpack.gb_per_sec() / ndjson.gb_per_sec(),
    );
}

fn main() {
    let params = parse_args();
    println!("TrajectDB v1.9.0 Track 4 — Zero-Copy DLPack v1.0 Training Feeder Benchmark");
    println!(
        "  RLVR workload: {} rollouts x {} tokens (batch_size={})",
        params.rlvr_count, params.rlvr_seq_len, params.rlvr_batch
    );
    println!(
        "  VLA  workload: {} robotics frames [24x24x3 RGB + 256x3 LiDAR + 32 proprio + 16x7 action] (batch_size={})",
        params.vla_count, params.vla_batch
    );

    // ── Workload 1: 100,000 RLVR Rollouts ──
    let (rlvr_batches, rlvr_bytes) =
        generate_rlvr_batches(params.rlvr_count, params.rlvr_seq_len, params.rlvr_batch);
    let rlvr_arc = Arc::new(rlvr_batches);
    let rlvr_ring = std::env::temp_dir().join(format!(
        "trajectdb_bench_rlvr_{}.shm",
        std::process::id()
    ));

    let r_dlpack_raw = bench_rlvr_shm_dlpack(
        Arc::clone(&rlvr_arc),
        params.rlvr_count,
        rlvr_bytes,
        &rlvr_ring,
        false,
        "Zero-Copy ShmTensorRing + DLPack v1.0",
    );
    let r_dlpack_crc = bench_rlvr_shm_dlpack(
        Arc::clone(&rlvr_arc),
        params.rlvr_count,
        rlvr_bytes,
        &rlvr_ring,
        true,
        "Zero-Copy ShmTensorRing + DLPack (CRC)",
    );
    let r_arrow = bench_rlvr_arrow_ipc(&rlvr_arc, params.rlvr_count, rlvr_bytes);
    let r_parquet = bench_rlvr_parquet_copy(&rlvr_arc, params.rlvr_count, rlvr_bytes);
    let r_json = bench_rlvr_ndjson_etl(&rlvr_arc, params.rlvr_count, rlvr_bytes);
    print_table(
        &format!(
            "RLVR Rollouts ({} rollouts x {} tokens, {:.1} MB raw tensors)",
            params.rlvr_count,
            params.rlvr_seq_len,
            (rlvr_bytes as f64) / (1024.0 * 1024.0)
        ),
        "rollouts",
        &[r_dlpack_raw, r_dlpack_crc, r_arrow, r_parquet, r_json],
    );

    // ── Workload 2: 10,000 VLA Robotics Frames ──
    let (vla_batches, vla_bytes) = generate_vla_batches(params.vla_count, params.vla_batch);
    let vla_arc = Arc::new(vla_batches);
    let vla_ring = std::env::temp_dir().join(format!(
        "trajectdb_bench_vla_{}.shm",
        std::process::id()
    ));

    let v_dlpack_raw = bench_vla_shm_dlpack(
        Arc::clone(&vla_arc),
        params.vla_count,
        vla_bytes,
        &vla_ring,
        false,
        "Zero-Copy ShmTensorRing + DLPack v1.0",
    );
    let v_dlpack_crc = bench_vla_shm_dlpack(
        Arc::clone(&vla_arc),
        params.vla_count,
        vla_bytes,
        &vla_ring,
        true,
        "Zero-Copy ShmTensorRing + DLPack (CRC)",
    );
    let v_arrow = bench_vla_arrow_ipc(&vla_arc, params.vla_count, vla_bytes);
    let v_parquet = bench_vla_parquet_copy(&vla_arc, params.vla_count, vla_bytes);
    let v_json = bench_vla_ndjson_etl(&vla_arc, params.vla_count, vla_bytes);
    print_table(
        &format!(
            "VLA / FSD Robotics Frames ({} multimodal frames, {:.1} MB raw tensors)",
            params.vla_count,
            (vla_bytes as f64) / (1024.0 * 1024.0)
        ),
        "frames",
        &[v_dlpack_raw, v_dlpack_crc, v_arrow, v_parquet, v_json],
    );
}
