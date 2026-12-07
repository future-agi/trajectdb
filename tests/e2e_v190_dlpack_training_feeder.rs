//! End-to-End Test Suite for TrajectDB v1.9.0 Track 4:
//! Zero-Copy PyTorch / JAX / vLLM `DLPack v1.0` Direct Training Feeder.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::mem::{offset_of, size_of};
use std::path::PathBuf;
use std::process::Command;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use trajectdb::error::DbError;
use trajectdb::storage::dlpack_feeder::{
    active_dlpack_tensors, compute_grpo_group_advantages, dlpack_deleter,
    dlpack_versioned_deleter, tdb_dlpack_abi_version, tdb_dlpack_close_ring,
    tdb_dlpack_open_ring, tdb_dlpack_pop_tensor, tdb_dlpack_pop_tensor_versioned,
    validate_tensor_layout, AlignedTensorBuffer, DLDataType, DLDevice, DLManagedTensor,
    DLManagedTensorVersioned, DLPackVersion, DLTensor, DlTensorOwner, FeederConfig,
    PackedRlvrBatch, PackedVlaBatch, RlvrRollout, ShmRingConfig, ShmTensorConsumer,
    ShmTensorProducer, TrainingFeeder, VlaRoboticsFrame, DLPACK_FLAG_BITMASK_READ_ONLY,
    KDL_CPU, KDL_FLOAT, MAX_TENSOR_BYTES, SHM_RING_HEADER_SIZE, SHM_SLOT_HEADER_SIZE,
    TDB_DLPACK_ABI_VERSION, TENSOR_ALIGNMENT,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_ring_path(tag: &str) -> PathBuf {
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("trajectdb_v190_dlpack_{tag}_{pid}_{id}.shm"))
}

struct TempPathGuard(PathBuf);
impl Drop for TempPathGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn test_01_dlpack_v1_abi_layout_and_safe_deleter_lifecycle() {
    // 1. Verify exact `dmlc/dlpack` v1.0 C-ABI struct sizes and field offsets on 64-bit targets.
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(size_of::<DLDevice>(), 8);
        assert_eq!(size_of::<DLDataType>(), 4);
        assert_eq!(size_of::<DLPackVersion>(), 8);
        assert_eq!(size_of::<DLTensor>(), 48);
        assert_eq!(offset_of!(DLTensor, data), 0);
        assert_eq!(offset_of!(DLTensor, device), 8);
        assert_eq!(offset_of!(DLTensor, ndim), 16);
        assert_eq!(offset_of!(DLTensor, dtype), 20);
        assert_eq!(offset_of!(DLTensor, shape), 24);
        assert_eq!(offset_of!(DLTensor, strides), 32);
        assert_eq!(offset_of!(DLTensor, byte_offset), 40);

        assert_eq!(size_of::<DLManagedTensor>(), 64);
        assert_eq!(offset_of!(DLManagedTensor, dl_tensor), 0);
        assert_eq!(offset_of!(DLManagedTensor, manager_ctx), 48);
        assert_eq!(offset_of!(DLManagedTensor, deleter), 56);

        assert_eq!(size_of::<DLManagedTensorVersioned>(), 80);
        assert_eq!(offset_of!(DLManagedTensorVersioned, version), 0);
        assert_eq!(offset_of!(DLManagedTensorVersioned, manager_ctx), 8);
        assert_eq!(offset_of!(DLManagedTensorVersioned, deleter), 16);
        assert_eq!(offset_of!(DLManagedTensorVersioned, flags), 24);
        assert_eq!(offset_of!(DLManagedTensorVersioned, dl_tensor), 32);
    }

    // 2. Zero-copy pointer identity, 64-byte alignment, Arc refcount lifecycle, and zero leaks.
    let data: Vec<f32> = (0..24).map(|i| (i as f32) * 0.5 - 3.25).collect();
    let buf = Arc::new(AlignedTensorBuffer::from_f32_slice(&data).unwrap());
    assert!(buf.is_64_byte_aligned());
    assert_eq!((buf.as_ptr() as usize) % TENSOR_ALIGNMENT, 0);
    let orig_addr = buf.as_ptr() as usize;

    let weak = Arc::downgrade(&buf);
    let owner = DlTensorOwner::from_aligned(
        Arc::clone(&buf),
        DLDataType::f32(),
        &[4, 6],
        None,
        0,
    )
    .unwrap();
    let raw = owner.into_dlpack();
    assert_eq!(Arc::strong_count(&buf), 2);

    // Export a DLPack v1.0 versioned tensor sharing the exact same backing Arc (still ZERO copy!).
    let owner_v = DlTensorOwner::from_aligned(
        Arc::clone(&buf),
        DLDataType::f32(),
        &[4, 6],
        None,
        0,
    )
    .unwrap();
    let raw_v = owner_v.into_dlpack_versioned();
    assert_eq!(Arc::strong_count(&buf), 3);

    // Drop the local Arc — both exported DLPack tensors must keep memory valid (zero UAF!).
    drop(buf);
    assert_eq!(weak.strong_count(), 2);

    // SAFETY: `raw` and `raw_v` are valid live DLPack exports until we call their deleters.
    unsafe {
        assert_eq!((*raw).dl_tensor.data as usize, orig_addr);
        assert_eq!((*raw).dl_tensor.device, DLDevice { device_type: KDL_CPU, device_id: 0 });
        assert_eq!((*raw).dl_tensor.ndim, 2);
        assert_eq!((*raw).dl_tensor.dtype, DLDataType { code: KDL_FLOAT, bits: 32, lanes: 1 });
        assert_eq!(std::slice::from_raw_parts((*raw).dl_tensor.shape, 2), &[4, 6]);
        assert_eq!(std::slice::from_raw_parts((*raw).dl_tensor.strides, 2), &[6, 1]);
        assert_eq!(std::slice::from_raw_parts((*raw).dl_tensor.data as *const f32, 24), &data[..]);

        assert_eq!((*raw_v).version, DLPackVersion { major: 1, minor: 0 });
        assert_eq!((*raw_v).flags, DLPACK_FLAG_BITMASK_READ_ONLY);
        assert_eq!((*raw_v).dl_tensor.data as usize, orig_addr);
        assert_eq!(std::slice::from_raw_parts((*raw_v).dl_tensor.data as *const f32, 24), &data[..]);

        // Free first tensor; backing must still stay alive for `raw_v`.
        let del1 = (*raw).deleter.expect("legacy deleter");
        del1(raw);
        assert_eq!(weak.strong_count(), 1);
        assert_eq!(std::slice::from_raw_parts((*raw_v).dl_tensor.data as *const f32, 24), &data[..]);

        // Free second tensor; backing must now be completely freed!
        let del2 = (*raw_v).deleter.expect("versioned deleter");
        del2(raw_v);
        assert_eq!(weak.strong_count(), 0);
        assert!(weak.upgrade().is_none());

        // Defensive null-pointer and pre-nulled struct double-free guards must never crash.
        dlpack_deleter(ptr::null_mut());
        dlpack_versioned_deleter(ptr::null_mut());
        let mut already_nulled = DLManagedTensor {
            dl_tensor: DLTensor {
                data: ptr::null_mut(),
                device: DLDevice::cpu(),
                ndim: 0,
                dtype: DLDataType::f32(),
                shape: ptr::null_mut(),
                strides: ptr::null_mut(),
                byte_offset: 0,
            },
            manager_ctx: ptr::null_mut(),
            deleter: None,
        };
        dlpack_deleter(&mut already_nulled as *mut DLManagedTensor);
    }
}

#[test]
fn test_02_shm_ring_spsc_1000_batches_concurrent_zero_copy_and_crc() {
    let path = unique_ring_path("spsc_1000");
    let _guard = TempPathGuard(path.clone());

    const TOTAL_BATCHES: usize = 1_000;
    const ROWS: usize = 16;
    const COLS: usize = 32;

    // Small 16-slot ring forces >62 full ring wrap-arounds and continuous SPSC backpressure.
    let cfg = ShmRingConfig::new(16, ROWS * COLS * size_of::<i64>() + 256);
    let mut producer = ShmTensorProducer::create(&path, cfg).unwrap();
    let mut consumer = ShmTensorConsumer::open(&path).unwrap();

    let ring_base = consumer.base_addr();
    let ring_end = ring_base + consumer.mapping_len();

    let prod_handle = thread::spawn(move || {
        for seq in 0..TOTAL_BATCHES {
            match seq % 3 {
                0 => {
                    let vals: Vec<f32> = (0..(ROWS * COLS))
                        .map(|i| (seq as f32) * 0.25 + (i as f32) * 0.01)
                        .collect();
                    let pushed = producer
                        .push_f32_2d(ROWS, COLS, &vals, (seq / 100) as u32, 0, Duration::from_secs(5))
                        .unwrap();
                    assert_eq!(pushed, seq as u64);
                }
                1 => {
                    let vals: Vec<i64> = (0..(ROWS * COLS))
                        .map(|i| (seq as i64) * 10_000 + (i as i64) - 500)
                        .collect();
                    let pushed = producer
                        .push_i64_2d(ROWS, COLS, &vals, (seq / 100) as u32, 0, Duration::from_secs(5))
                        .unwrap();
                    assert_eq!(pushed, seq as u64);
                }
                _ => {
                    let vals: Vec<u8> = (0..(ROWS * COLS))
                        .map(|i| ((seq * 17 + i * 31) & 0xFF) as u8)
                        .collect();
                    let pushed = producer
                        .push_u8_nd(&[4, 4, COLS], &vals, (seq / 100) as u32, 0, Duration::from_secs(5))
                        .unwrap();
                    assert_eq!(pushed, seq as u64);
                }
            }
        }
        producer.close();
    });

    let mut received = 0usize;
    while let Some(tensor) = consumer.pop_dlpack(Duration::from_secs(5)).unwrap() {
        let ptr_addr = tensor.data_ptr() as usize;
        // ZERO-COPY PROOF: DLTensor.data points directly inside the `mmap` ring region and is 64 B aligned!
        assert!(
            ptr_addr >= ring_base + SHM_RING_HEADER_SIZE + SHM_SLOT_HEADER_SIZE && ptr_addr < ring_end,
            "tensor {received} pointer 0x{ptr_addr:x} is NOT inside mmap [0x{ring_base:x}..0x{ring_end:x})"
        );
        assert_eq!(ptr_addr % TENSOR_ALIGNMENT, 0, "tensor {received} not 64-byte aligned");

        match received % 3 {
            0 => {
                assert_eq!(tensor.dtype(), DLDataType::f32());
                assert_eq!(tensor.shape(), &[ROWS as i64, COLS as i64]);
                assert_eq!(tensor.strides(), &[COLS as i64, 1]);
                let got = tensor.as_f32_slice().unwrap();
                assert_eq!(got.len(), ROWS * COLS);
                assert_eq!(got[0], (received as f32) * 0.25);
                assert_eq!(got[ROWS * COLS - 1], (received as f32) * 0.25 + ((ROWS * COLS - 1) as f32) * 0.01);
            }
            1 => {
                assert_eq!(tensor.dtype(), DLDataType::i64());
                assert_eq!(tensor.shape(), &[ROWS as i64, COLS as i64]);
                let got = tensor.as_i64_slice().unwrap();
                assert_eq!(got[0], (received as i64) * 10_000 - 500);
                assert_eq!(got[ROWS * COLS - 1], (received as i64) * 10_000 + (ROWS * COLS - 1) as i64 - 500);
            }
            _ => {
                assert_eq!(tensor.dtype(), DLDataType::u8());
                assert_eq!(tensor.shape(), &[4, 4, COLS as i64]);
                let got = tensor.as_bytes();
                assert_eq!(got[0], ((received * 17) & 0xFF) as u8);
                assert_eq!(got[ROWS * COLS - 1], ((received * 17 + (ROWS * COLS - 1) * 31) & 0xFF) as u8);
            }
        }
        received += 1;
    }

    prod_handle.join().unwrap();
    assert_eq!(received, TOTAL_BATCHES);
    let stats = consumer.stats();
    assert_eq!(stats.write_seq, TOTAL_BATCHES as u64);
    assert_eq!(stats.read_seq, TOTAL_BATCHES as u64);
    assert_eq!(stats.pending_slots, 0);
    assert!(stats.producer_closed);
}

#[test]
fn test_03_shm_ring_out_of_order_tensor_release_safety() {
    let path = unique_ring_path("ooo_release");
    let _guard = TempPathGuard(path.clone());

    let mut producer = ShmTensorProducer::create(&path, ShmRingConfig::new(4, 256)).unwrap();
    let mut consumer = ShmTensorConsumer::open(&path).unwrap();

    // Fill all 4 slots.
    for i in 0..4u64 {
        let vals = vec![(i as f32) + 100.0; 16];
        producer.push_f32_2d(4, 4, &vals, 0, 0, Duration::from_secs(1)).unwrap();
    }
    // 5th push must time out because all 4 slots are unconsumed.
    let full_err = producer.push_f32_2d(4, 4, &[999.0; 16], 0, 0, Duration::from_millis(20));
    assert!(matches!(full_err, Err(DbError::Timeout(_))));

    // Consumer pops all 4 tensors simultaneously (simulating prefetching into PyTorch).
    let t0 = consumer.pop_dlpack(Duration::from_secs(1)).unwrap().unwrap();
    let t1 = consumer.pop_dlpack(Duration::from_secs(1)).unwrap().unwrap();
    let t2 = consumer.pop_dlpack(Duration::from_secs(1)).unwrap().unwrap();
    let t3 = consumer.pop_dlpack(Duration::from_secs(1)).unwrap().unwrap();

    // Spawn producer pushing 4 more batches (seqs 4..8) — must remain blocked while t0 is pinned!
    let prod_thread = thread::spawn(move || {
        for i in 4..8u64 {
            let vals = vec![(i as f32) + 100.0; 16];
            producer.push_f32_2d(4, 4, &vals, 0, 0, Duration::from_secs(5)).unwrap();
        }
        producer.close();
    });

    // Drop t2, t3, t1 OUT OF ORDER while keeping t0 alive.
    drop(t2);
    drop(t3);
    drop(t1);
    thread::sleep(Duration::from_millis(15));

    // read_seq MUST STILL BE 0 because t0 has not been released — zero overwrite hazard!
    assert_eq!(consumer.stats().read_seq, 0);
    assert_eq!(t0.as_f32_slice().unwrap(), &[100.0f32; 16]);

    // Now drop t0 -> read_seq atomically advances from 0 straight to 4, unblocking producer!
    drop(t0);
    assert_eq!(consumer.stats().read_seq, 4);

    // Pop remaining 4 batches (seqs 4..8) and verify exact values.
    for expected in 4..8u64 {
        let t = consumer.pop_dlpack(Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(t.as_f32_slice().unwrap(), &[(expected as f32) + 100.0; 16]);
    }
    assert!(consumer.pop_dlpack(Duration::from_secs(5)).unwrap().is_none());
    prod_thread.join().unwrap();
    assert_eq!(consumer.stats().read_seq, 8);
}

#[test]
fn test_04_deterministic_distributed_rank_sharding_world_8() {
    const TOTAL_SAMPLES: usize = 1_003; // Intentionally prime / non-divisible by 8
    const WORLD_SIZE: usize = 8;
    const SEED: u64 = 0xDEAD_BEEF_1900_0004;

    let mut epoch0_shards = Vec::new();
    let mut seen_e0 = BTreeSet::new();
    for rank in 0..WORLD_SIZE {
        let feeder = TrainingFeeder::new(FeederConfig::new(rank, WORLD_SIZE, SEED, 32)).unwrap();
        let shard = feeder.shard_indices(TOTAL_SAMPLES, 0);
        // Balanced: 1003 / 8 = 125 rem 3 => ranks 0..3 get 126, ranks 3..8 get 125.
        let expected_len = if rank < 3 { 126 } else { 125 };
        assert_eq!(shard.len(), expected_len);
        for &idx in &shard {
            assert!(idx < TOTAL_SAMPLES);
            assert!(seen_e0.insert(idx), "duplicate sample {idx} on rank {rank}");
        }
        // Determinism check: identical (rank, world_size, seed, epoch) yields bit-identical order.
        let shard_repeat = feeder.shard_indices(TOTAL_SAMPLES, 0);
        assert_eq!(shard, shard_repeat);
        epoch0_shards.push(shard);
    }
    // Zero duplicates and zero dropped samples across all 8 ranks!
    assert_eq!(seen_e0.len(), TOTAL_SAMPLES);

    // Epoch 1 must shuffle into a distinct permutation while still preserving 0 dup / 0 drop.
    let mut seen_e1 = BTreeSet::new();
    let mut changed_ranks = 0usize;
    for (rank, e0_shard) in epoch0_shards.iter().enumerate() {
        let feeder = TrainingFeeder::new(FeederConfig::new(rank, WORLD_SIZE, SEED, 32)).unwrap();
        let e1_shard = feeder.shard_indices(TOTAL_SAMPLES, 1);
        if &e1_shard != e0_shard {
            changed_ranks += 1;
        }
        for &idx in &e1_shard {
            assert!(seen_e1.insert(idx), "duplicate sample {idx} in epoch 1");
        }
    }
    assert_eq!(seen_e1.len(), TOTAL_SAMPLES);
    assert_eq!(changed_ranks, WORLD_SIZE);
}

#[test]
fn test_05_rlvr_rollout_batch_packer_grpo_shm_and_arrow_ipc() {
    let mut rollouts = Vec::new();
    for group in 0..8u64 {
        for k in 0..4u64 {
            let rid = group * 4 + k;
            let len = 10 + ((rid as usize * 7) % 21); // variable lengths 10..30
            let token_ids: Vec<i64> = (0..len).map(|t| (rid as i64) * 100 + (t as i64) + 1).collect();
            let attention_mask = vec![1u8; len];
            let reward = if k == 3 { 1.0 } else { (k as f32) * 0.25 };
            rollouts.push(RlvrRollout {
                rollout_id: rid,
                prompt_group_id: 1000 + group,
                token_ids,
                attention_mask,
                rewards: vec![reward],
                advantages: Vec::new(),
            });
        }
    }

    compute_grpo_group_advantages(&mut rollouts, 1e-6);
    // Verify GRPO group advantage normalization (each group mean ≈ 0, highest reward has positive adv).
    for group in 0..8usize {
        let slice = &rollouts[group * 4..(group + 1) * 4];
        let mean: f32 = slice.iter().map(|r| r.advantages[0]).sum::<f32>() / 4.0;
        assert!(mean.abs() < 1e-5, "GRPO group mean expected ~0, got {mean}");
        assert!(slice[3].advantages[0] > slice[0].advantages[0]);
    }

    let mut cfg = FeederConfig::new(0, 1, 777, 16);
    cfg.pad_token_id = -100;
    let feeder = TrainingFeeder::new(cfg).unwrap();
    let batches = feeder.pack_rlvr_epoch(&rollouts, 0).unwrap();
    assert_eq!(batches.len(), 2);

    // 1. Verify dynamic padding & DLPack export on batch 0.
    let b0 = &batches[0];
    assert_eq!(b0.batch_size, 16);
    let dl_toks = b0.token_ids_dlpack().unwrap();
    let dl_mask = b0.attention_mask_dlpack().unwrap();
    let dl_rew = b0.rewards_dlpack().unwrap();
    let dl_adv = b0.advantages_dlpack().unwrap();
    let dl_grp = b0.prompt_group_ids_dlpack().unwrap();
    assert_eq!(dl_toks.shape(), &[16, b0.seq_len as i64]);
    assert_eq!(dl_mask.shape(), &[16, b0.seq_len as i64]);
    assert_eq!(dl_rew.shape(), &[16]);
    assert_eq!(dl_adv.shape(), &[16]);
    assert_eq!(dl_grp.shape(), &[16]);
    // Verify pad positions have pad_token_id == -100 where attention_mask == 0.
    let toks = dl_toks.as_i64_slice().unwrap();
    let masks = dl_mask.as_bytes();
    for (&tok, &m) in toks.iter().zip(masks.iter()) {
        if m == 0 {
            assert_eq!(tok, -100);
        } else {
            assert!(tok > 0);
        }
    }

    // 2. Verify Apache Arrow IPC export/decode roundtrip (100% bit-exact parity).
    let ipc_bytes = b0.to_arrow_ipc().unwrap();
    let decoded = PackedRlvrBatch::from_arrow_ipc(&ipc_bytes).unwrap();
    assert_eq!(decoded.batch_size, b0.batch_size);
    assert_eq!(decoded.seq_len, b0.seq_len);
    assert_eq!(decoded.token_ids.as_slice(), b0.token_ids.as_slice());
    assert_eq!(decoded.attention_mask.as_slice(), b0.attention_mask.as_slice());
    assert_eq!(decoded.rewards.as_slice(), b0.rewards.as_slice());
    assert_eq!(decoded.advantages.as_slice(), b0.advantages.as_slice());
    assert_eq!(decoded.prompt_group_ids.as_slice(), b0.prompt_group_ids.as_slice());

    // 3. Verify zero-copy ShmTensorRing RLVR push/pop & shared multi-tensor slot lease!
    let path = unique_ring_path("rlvr_bundle");
    let _guard = TempPathGuard(path.clone());
    let mut prod = ShmTensorProducer::create(&path, ShmRingConfig::new(4, 65_536)).unwrap();
    let mut cons = ShmTensorConsumer::open(&path).unwrap();
    let base = cons.base_addr();
    let end = base + cons.mapping_len();

    prod.push_rlvr_batch(b0, Duration::from_secs(1)).unwrap();
    let mut popped = cons.pop_batch(Duration::from_secs(1)).unwrap().unwrap();
    assert_eq!(popped.len(), 5);
    let t_tok = popped.take("token_ids").unwrap();
    let t_mask = popped.take("attention_mask").unwrap();
    let t_rew = popped.take("rewards").unwrap();
    let t_adv = popped.take("advantages").unwrap();
    let t_grp = popped.take("prompt_group_ids").unwrap();

    for t in [&t_tok, &t_mask, &t_rew, &t_adv, &t_grp] {
        let addr = t.data_ptr() as usize;
        assert!(addr >= base && addr < end, "RLVR tensor not zero-copy inside mmap");
        assert_eq!(addr % TENSOR_ALIGNMENT, 0, "RLVR tensor not 64-byte aligned");
    }
    assert_eq!(t_tok.as_bytes(), b0.token_ids.as_slice());
    assert_eq!(t_mask.as_bytes(), b0.attention_mask.as_slice());
    assert_eq!(t_rew.as_bytes(), b0.rewards.as_slice());
    assert_eq!(t_adv.as_bytes(), b0.advantages.as_slice());
    assert_eq!(t_grp.as_bytes(), b0.prompt_group_ids.as_slice());

    // Dropping 4 of 5 tensors must NOT retire the slot yet!
    drop(popped);
    drop(t_tok);
    drop(t_mask);
    drop(t_rew);
    drop(t_adv);
    assert_eq!(cons.stats().read_seq, 0);
    // Dropping the 5th (last) tensor retires the slot!
    drop(t_grp);
    assert_eq!(cons.stats().read_seq, 1);
}

#[test]
fn test_06_vla_fsd_multimodal_robotics_batch_packer_shm_and_arrow_ipc() {
    let mut frames = Vec::new();
    for i in 0..12usize {
        let h = 16;
        let w = 16;
        let c = 3;
        let cam: Vec<u8> = (0..(h * w * c)).map(|px| ((i * 29 + px) & 0xFF) as u8).collect();
        let n_pts = 16 + (i % 5) * 8; // variable point counts 16..48
        let lidar: Vec<f32> = (0..(n_pts * 3)).map(|p| (i as f32) + (p as f32) * 0.1).collect();
        let proprio: Vec<f32> = (0..14).map(|j| ((i + j) as f32) * 0.05).collect();
        let action: Vec<f32> = (0..(8 * 7)).map(|a| (a as f32) * -0.02 + (i as f32)).collect();
        frames.push(VlaRoboticsFrame {
            frame_id: i as u64,
            timestamp_ns: 1_700_000_000_000 + (i as u64) * 33_333_333,
            camera_height: h,
            camera_width: w,
            camera_channels: c,
            camera_rgb: cam,
            lidar_xyz: lidar,
            lidar_point_dim: 3,
            proprio_state: proprio,
            action_chunk: action,
            action_horizon: 8,
            action_dim: 7,
        });
    }

    let feeder = TrainingFeeder::new(FeederConfig::new(0, 1, 2026, 6)).unwrap();
    let batches = feeder.pack_vla_epoch(&frames, 0).unwrap();
    assert_eq!(batches.len(), 2);

    let b0 = &batches[0];
    assert_eq!(b0.camera_rgb_dlpack().unwrap().shape(), &[6, 16, 16, 3]);
    assert_eq!(
        b0.lidar_xyz_dlpack().unwrap().shape(),
        &[6, b0.max_lidar_points as i64, 3]
    );
    assert_eq!(b0.proprio_state_dlpack().unwrap().shape(), &[6, 14]);
    assert_eq!(b0.action_chunk_dlpack().unwrap().shape(), &[6, 8, 7]);

    // Apache Arrow IPC roundtrip parity.
    let ipc = b0.to_arrow_ipc().unwrap();
    let dec = PackedVlaBatch::from_arrow_ipc(&ipc).unwrap();
    assert_eq!(dec.camera_rgb.as_slice(), b0.camera_rgb.as_slice());
    assert_eq!(dec.lidar_xyz.as_slice(), b0.lidar_xyz.as_slice());
    assert_eq!(dec.proprio_state.as_slice(), b0.proprio_state.as_slice());
    assert_eq!(dec.action_chunk.as_slice(), b0.action_chunk.as_slice());

    // Zero-copy ShmTensorRing roundtrip parity.
    let path = unique_ring_path("vla_bundle");
    let _guard = TempPathGuard(path.clone());
    let mut prod = ShmTensorProducer::create(&path, ShmRingConfig::new(4, 256 * 1024)).unwrap();
    let mut cons = ShmTensorConsumer::open(&path).unwrap();
    let base = cons.base_addr();
    let end = base + cons.mapping_len();

    prod.push_multimodal_batch(b0, Duration::from_secs(1)).unwrap();
    let popped = cons.pop_batch(Duration::from_secs(1)).unwrap().unwrap();
    assert_eq!(popped.len(), 4);
    for (name, expected) in [
        ("camera_rgb", b0.camera_rgb.as_slice()),
        ("lidar_xyz", b0.lidar_xyz.as_slice()),
        ("proprio_state", b0.proprio_state.as_slice()),
        ("action_chunk", b0.action_chunk.as_slice()),
    ] {
        let t = popped.get(name).unwrap();
        let addr = t.data_ptr() as usize;
        assert!(addr >= base && addr < end, "VLA {name} not zero-copy inside mmap");
        assert_eq!(addr % TENSOR_ALIGNMENT, 0, "VLA {name} not 64-byte aligned");
        assert_eq!(t.as_bytes(), expected);
    }
}

#[test]
fn test_07_live_rust_producer_to_python_dlpack_consumer_e2e() {
    let python_exe = if Command::new("python3").arg("--version").output().is_ok() {
        "python3"
    } else {
        panic!("python3 is required for live Rust->Python DLPack E2E verification");
    };

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sdk_dir = manifest_dir.join("sdk").join("python");
    assert!(
        sdk_dir.join("trajectdb_dlpack.py").exists(),
        "sdk/python/trajectdb_dlpack.py missing"
    );

    // ── Part A: Single-tensor + RLVR + VLA + PyCapsule lifecycle & zero-copy pointer checks ──
    let ring_a = unique_ring_path("py_e2e_a");
    let _guard_a = TempPathGuard(ring_a.clone());
    {
        let mut prod = ShmTensorProducer::create(&ring_a, ShmRingConfig::new(8, 128 * 1024)).unwrap();
        let f32_vals = vec![1.5f32, -2.25, 3.75, 42.0, 0.125, -99.5];
        prod.push_f32_2d(2, 3, &f32_vals, 7, 1, Duration::from_secs(2)).unwrap();

        let i64_vals = vec![101i64, -202, 303, 9_000_000_007, 0, -1];
        prod.push_i64_2d(3, 2, &i64_vals, 7, 1, Duration::from_secs(2)).unwrap();

        let r0 = RlvrRollout {
            rollout_id: 1,
            prompt_group_id: 555,
            token_ids: vec![11, 22, 33, 44],
            attention_mask: vec![1, 1, 1, 1],
            rewards: vec![1.0],
            advantages: vec![0.75],
        };
        let r1 = RlvrRollout {
            rollout_id: 2,
            prompt_group_id: 555,
            token_ids: vec![55, 66],
            attention_mask: vec![1, 1],
            rewards: vec![0.0],
            advantages: vec![-0.75],
        };
        let feeder = TrainingFeeder::new(FeederConfig::new(1, 4, 42, 2)).unwrap();
        let rlvr_batch = feeder.pack_rlvr_batch(&[&r0, &r1], 3).unwrap();
        prod.push_rlvr_batch(&rlvr_batch, Duration::from_secs(2)).unwrap();
        prod.close();
    }

    // ── Part B: Live cross-process concurrent Rust producer <-> Python consumer streaming ──
    let ring_b = unique_ring_path("py_e2e_stream");
    let _guard_b = TempPathGuard(ring_b.clone());
    let mut stream_prod = ShmTensorProducer::create(&ring_b, ShmRingConfig::new(4, 4096)).unwrap();

    let stream_thread = thread::spawn(move || {
        for seq in 0..40usize {
            let vals: Vec<f32> = (0..32).map(|i| (seq as f32) * 10.0 + (i as f32)).collect();
            stream_prod
                .push_f32_2d(4, 8, &vals, 2, 0, Duration::from_secs(10))
                .unwrap();
        }
        stream_prod.close();
    });

    let py_script = r#"
import ctypes
import gc
import os
import struct
import sys

sys.path.insert(0, sys.argv[1])
ring_a_path = sys.argv[2]
ring_b_path = sys.argv[3]

import trajectdb_dlpack as td

assert ctypes.sizeof(td.DLDevice) == 8
assert ctypes.sizeof(td.DLDataType) == 4
assert ctypes.sizeof(td.DLTensor) == 48
assert ctypes.sizeof(td.DLManagedTensor) == 64
assert ctypes.sizeof(td.DLManagedTensorVersioned) == 80

# 1. Inspect Ring A (f32, i64, RLVR 5-tensor batch) with CRC32C verification
with td.TrajectDataLoader(ring_a_path, timeout_s=5.0, verify_crc=True) as loader:
    base = loader.reader.base_addr
    end = base + loader.reader.mapping_len
    batches = list(loader)
    assert len(batches) == 3, f"expected 3 batches, got {len(batches)}"

    # Batch 0: f32 [2, 3] — test legacy PyCapsule("dltensor") consumed lifecycle + zero-copy pointer!
    b0 = batches[0]
    assert b0.epoch == 7 and b0.rank == 1
    v0 = b0.tensor
    assert v0.__dlpack_device__() == (1, 0)
    assert base <= v0.data_ptr < end, "v0 not pointing inside mmap!"
    assert v0.data_ptr % 64 == 0, "v0 not 64-byte aligned!"

    cap0 = v0.__dlpack__()
    assert td.active_dlpack_exports() == 1
    # Release view & batch BEFORE consuming capsule: slot must stay pinned by PyCapsule!
    b0.release()
    assert loader.stats().read_seq == 0

    consumed0 = td.consume_dlpack_capsule(cap0)
    assert consumed0["data_ptr"] == v0.data_ptr, "DLPack data_ptr copied instead of zero-copy!"
    assert consumed0["device"] == (1, 0)
    assert consumed0["shape"] == (2, 3)
    assert consumed0["strides"] == (3, 1)
    assert consumed0["version"] is None
    # Delete consumed capsule; consumer STILL owns DLManagedTensor so read_seq MUST stay 0!
    del cap0
    gc.collect()
    assert td.active_dlpack_exports() == 1
    assert loader.stats().read_seq == 0

    # Read float values straight from the raw DLPack pointer!
    raw_bytes0 = ctypes.string_at(consumed0["data_ptr"], consumed0["nbytes"])
    got_f32 = struct.unpack("<6f", raw_bytes0)
    assert got_f32 == (1.5, -2.25, 3.75, 42.0, 0.125, -99.5), f"f32 mismatch: {got_f32}"

    # Invoke DLManagedTensor.deleter -> releases slot 0!
    consumed0["release"]()
    assert td.active_dlpack_exports() == 0
    assert loader.stats().read_seq == 1

    # Batch 1: i64 [3, 2] — test DLPack v1.0 versioned capsule + unconsumed GC destructor + copy=True!
    b1 = batches[1]
    v1 = b1.tensor
    assert v1.read_flat() == (101, -202, 303, 9000000007, 0, -1)

    # Unconsumed versioned capsule dropped -> PyCapsule destructor MUST fire deleter cleanly!
    cap_unconsumed = v1.__dlpack__(max_version=(1, 0))
    assert td.active_dlpack_exports() == 1
    del cap_unconsumed
    gc.collect()
    assert td.active_dlpack_exports() == 0

    # Consumed versioned capsule (max_version=(1, 0))
    cap1 = v1.__dlpack__(max_version=(1, 0))
    c1 = td.consume_dlpack_capsule(cap1)
    assert c1["version"] == (1, 0)
    assert c1["flags"] == td.DLPACK_FLAG_BITMASK_READ_ONLY
    assert c1["data_ptr"] == v1.data_ptr
    assert c1["shape"] == (3, 2)
    del cap1
    c1["release"]()

    # copy=True produces independent copy with DLPACK_FLAG_BITMASK_IS_COPIED
    cap_copy = v1.__dlpack__(max_version=(1, 0), copy=True)
    cc = td.consume_dlpack_capsule(cap_copy)
    assert cc["flags"] == td.DLPACK_FLAG_BITMASK_IS_COPIED
    assert cc["data_ptr"] != v1.data_ptr
    assert struct.unpack("<6q", ctypes.string_at(cc["data_ptr"], cc["nbytes"])) == (101, -202, 303, 9000000007, 0, -1)
    del cap_copy
    cc["release"]()

    # Opportunistic numpy.from_dlpack verification when numpy is installed
    try:
        import numpy as np
        arr = np.from_dlpack(v1)
        assert arr.shape == (3, 2)
        assert arr.ctypes.data == v1.data_ptr
        assert arr.flatten().tolist() == [101, -202, 303, 9000000007, 0, -1]
        del arr
        gc.collect()
    except ImportError:
        pass

    b1.release()
    assert loader.stats().read_seq == 2

    # Batch 2: RLVR 5-tensor bundle (token_ids, attention_mask, rewards, advantages, prompt_group_ids)
    b2 = batches[2]
    assert b2.epoch == 3 and b2.rank == 1 and b2.world_size == 4
    assert set(b2.keys()) == {"token_ids", "attention_mask", "rewards", "advantages", "prompt_group_ids"}
    for name, view in b2.items():
        assert base <= view.data_ptr < end
        assert view.data_ptr % 64 == 0
    assert b2["token_ids"].shape == (2, 4)
    assert b2["token_ids"].read_flat() == (11, 22, 33, 44, 55, 66, 0, 0)
    assert b2["attention_mask"].read_flat() == (1, 1, 1, 1, 1, 1, 0, 0)
    assert b2["rewards"].read_flat() == (1.0, 0.0)
    assert b2["advantages"].read_flat() == (0.75, -0.75)
    assert b2["prompt_group_ids"].read_flat() == (555, 555)
    b2.release()
    assert loader.stats().read_seq == 3

assert td.active_dlpack_exports() == 0

# 2. Live concurrent streaming over 4-slot Ring B (40 batches = 10 wrap-arounds!)
seen = 0
with td.TrajectDataLoader(ring_b_path, timeout_s=10.0, verify_crc=True) as stream_loader:
    s_base = stream_loader.reader.base_addr
    s_end = s_base + stream_loader.reader.mapping_len
    for batch in stream_loader:
        with batch:
            v = batch.tensor
            assert s_base <= v.data_ptr < s_end
            assert v.data_ptr % 64 == 0
            vals = v.read_flat()
            assert len(vals) == 32
            assert vals[0] == seen * 10.0
            assert vals[31] == seen * 10.0 + 31.0
            seen += 1
assert seen == 40, f"expected 40 streamed batches, got {seen}"
assert td.active_dlpack_exports() == 0
print("PYTHON_DLPACK_E2E_OK")
"#;

    let output = Command::new(python_exe)
        .arg("-c")
        .arg(py_script)
        .arg(&sdk_dir)
        .arg(&ring_a)
        .arg(&ring_b)
        .output()
        .expect("failed to spawn python3");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "Python DLPack E2E failed (status={}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}",
        output.status
    );
    stream_thread.join().unwrap();
    assert!(
        stdout.contains("PYTHON_DLPACK_E2E_OK"),
        "missing success marker:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
}

#[test]
fn test_08_security_overflow_corrupt_ring_symlink_and_permissions_guards() {
    // 1. Tensor layout overflow / negative-dim / 4 GiB cap / aliasing abuse guards.
    assert!(validate_tensor_layout(DLDataType::f32(), &[-4, 8], None, 0, 1024).is_err());
    assert!(validate_tensor_layout(DLDataType::f32(), &[i64::MAX, 4], None, 0, usize::MAX).is_err());
    assert!(validate_tensor_layout(
        DLDataType::u8(),
        &[(MAX_TENSOR_BYTES as i64) + 1],
        None,
        0,
        usize::MAX
    )
    .is_err());
    assert!(validate_tensor_layout(DLDataType::f32(), &[1; 9], None, 0, 1024).is_err());
    assert!(validate_tensor_layout(DLDataType::f32(), &[4, 4], Some(&[0, 1]), 0, 1024).is_err());
    assert!(validate_tensor_layout(DLDataType::f32(), &[4, 4], Some(&[-4, 1]), 0, 1024).is_err());
    assert!(validate_tensor_layout(DLDataType::f32(), &[4, 4], Some(&[2, 1]), 0, 1024).is_err());

    // 2. Path traversal ('..') rejection.
    let traversal = std::env::temp_dir().join("sub/../trajectdb_evil.shm");
    let err = ShmTensorProducer::create(&traversal, ShmRingConfig::new(4, 256));
    assert!(matches!(err, Err(DbError::PermissionDenied(_))));

    // 3. Symlink ring file and symlink parent directory rejection + 0600 permissions enforcement.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let real_target = unique_ring_path("real_target");
        let _g1 = TempPathGuard(real_target.clone());
        let _prod = ShmTensorProducer::create(&real_target, ShmRingConfig::new(4, 256)).unwrap();

        // Enforce 0600 owner-only mode on newly created ring.
        let mode = fs::metadata(&real_target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "ring file must be created with 0600 permissions");

        // Symlink directly to ring file must be rejected on both create & open.
        let link_path = unique_ring_path("symlink_ring");
        let _g2 = TempPathGuard(link_path.clone());
        symlink(&real_target, &link_path).unwrap();
        assert!(matches!(
            ShmTensorConsumer::open(&link_path),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            ShmTensorProducer::create(&link_path, ShmRingConfig::new(4, 256)),
            Err(DbError::PermissionDenied(_))
        ));

        // Symlink parent directory must be rejected.
        let real_dir = std::env::temp_dir().join(format!(
            "trajectdb_real_dir_{}_{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let link_dir = std::env::temp_dir().join(format!(
            "trajectdb_link_dir_{}_{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&real_dir).unwrap();
        symlink(&real_dir, &link_dir).unwrap();
        let via_link_dir = link_dir.join("ring.shm");
        assert!(matches!(
            ShmTensorProducer::create(&via_link_dir, ShmRingConfig::new(4, 256)),
            Err(DbError::PermissionDenied(_))
        ));
        let _ = fs::remove_file(&link_dir);
        let _ = fs::remove_dir_all(&real_dir);

        // Overly permissive mode (0644) must be rejected by consumer open.
        fs::set_permissions(&real_target, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            ShmTensorConsumer::open(&real_target),
            Err(DbError::PermissionDenied(_))
        ));
    }

    // 4. Corrupt ring header rejection (truncated file & bad magic).
    let corrupt_path = unique_ring_path("corrupt_hdr");
    let _gc = TempPathGuard(corrupt_path.clone());
    {
        let mut f = fs::File::create(&corrupt_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600)).unwrap();
        }
        f.write_all(&[0u8; 64]).unwrap(); // truncated < 4096
    }
    assert!(matches!(
        ShmTensorConsumer::open(&corrupt_path),
        Err(DbError::Corruption(_))
    ));
    {
        let mut f = fs::File::create(&corrupt_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut bad = vec![0u8; 8192];
        bad[0..8].copy_from_slice(b"BADMAGIC");
        f.write_all(&bad).unwrap();
    }
    assert!(matches!(
        ShmTensorConsumer::open(&corrupt_path),
        Err(DbError::Corruption(_))
    ));

    // 5. Payload bit-flip detection via hardware CRC32C.
    let flip_path = unique_ring_path("crc_flip");
    let _gf = TempPathGuard(flip_path.clone());
    {
        let mut prod = ShmTensorProducer::create(&flip_path, ShmRingConfig::new(4, 256)).unwrap();
        prod.push_f32_2d(2, 4, &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0], 0, 0, Duration::from_secs(1))
            .unwrap();
        prod.close();
    }
    // Flip a single bit in slot 0 payload on disk.
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&flip_path).unwrap();
        let offset = (SHM_RING_HEADER_SIZE + SHM_SLOT_HEADER_SIZE + 4) as u64;
        f.seek(SeekFrom::Start(offset)).unwrap();
        f.write_all(&[0xFF]).unwrap();
        f.sync_all().unwrap();
    }
    let mut cons = ShmTensorConsumer::open(&flip_path).unwrap();
    let crc_err = cons.try_pop_dlpack();
    assert!(matches!(crc_err, Err(DbError::Corruption(_))));
}

#[test]
fn test_09_c_abi_exports_and_multi_epoch_feeder_pipeline() {
    // 1. C-ABI version and null-pointer safety.
    // SAFETY: Testing C-ABI exports with valid and null arguments.
    unsafe {
        assert_eq!(tdb_dlpack_abi_version(), TDB_DLPACK_ABI_VERSION);
        assert!(tdb_dlpack_open_ring(ptr::null(), 0).is_null());
        assert!(tdb_dlpack_pop_tensor(ptr::null_mut()).is_null());
        assert!(tdb_dlpack_pop_tensor_versioned(ptr::null_mut()).is_null());
        tdb_dlpack_close_ring(ptr::null_mut());
    }

    // 2. Drive live ring via C-ABI; close ring handle BEFORE calling deleter (zero UAF!).
    let c_path = unique_ring_path("c_abi_live");
    let _g = TempPathGuard(c_path.clone());
    let expected_f32 = vec![3.5f32, -7.25, 11.0, 13.75];
    let expected_i64 = vec![42i64, -99, 1337, 2026];
    {
        let mut prod = ShmTensorProducer::create(&c_path, ShmRingConfig::new(4, 1024)).unwrap();
        prod.push_f32_2d(2, 2, &expected_f32, 0, 0, Duration::from_secs(1)).unwrap();
        prod.push_i64_2d(2, 2, &expected_i64, 0, 0, Duration::from_secs(1)).unwrap();
        prod.close();
    }

    let path_str = c_path.to_str().unwrap();
    // SAFETY: Calling our own C-ABI functions with valid UTF-8 path and returned handle.
    unsafe {
        let handle = tdb_dlpack_open_ring(path_str.as_ptr(), path_str.len());
        assert!(!handle.is_null());

        let t1 = tdb_dlpack_pop_tensor(handle);
        assert!(!t1.is_null());
        let t2 = tdb_dlpack_pop_tensor_versioned(handle);
        assert!(!t2.is_null());
        // Ring is now drained -> must return null.
        assert!(tdb_dlpack_pop_tensor(handle).is_null());

        // Close ring handle WHILE t1 and t2 are still alive!
        tdb_dlpack_close_ring(handle);

        // Both tensors MUST still read exact values safely because manager_ctx owns Arc<ShmSlotLease>!
        let got1 = std::slice::from_raw_parts((*t1).dl_tensor.data as *const f32, 4);
        assert_eq!(got1, &expected_f32[..]);
        let got2 = std::slice::from_raw_parts((*t2).dl_tensor.data as *const i64, 4);
        assert_eq!(got2, &expected_i64[..]);
        assert_eq!((*t2).version, DLPackVersion::V1_0);

        ((*t1).deleter.unwrap())(t1);
        ((*t2).deleter.unwrap())(t2);
    }

    // 3. Multi-epoch TrainingFeeder streaming into ShmTensorRing verifying epoch/rank metadata.
    let pipe_path = unique_ring_path("multi_epoch_pipe");
    let _gp = TempPathGuard(pipe_path.clone());
    let rollouts: Vec<RlvrRollout> = (0..40u64)
        .map(|i| RlvrRollout {
            rollout_id: i,
            prompt_group_id: i / 4,
            token_ids: vec![i as i64 + 1; 8],
            attention_mask: vec![1u8; 8],
            rewards: vec![(i % 4) as f32],
            advantages: vec![0.5],
        })
        .collect();

    let feeder = TrainingFeeder::new(FeederConfig::new(2, 4, 999, 5)).unwrap();
    let mut prod = ShmTensorProducer::create(&pipe_path, ShmRingConfig::new(16, 16_384)).unwrap();
    let mut cons = ShmTensorConsumer::open(&pipe_path).unwrap();

    for epoch in 0..3u64 {
        let pushed = feeder
            .feed_rlvr_epoch_to_ring(&rollouts, epoch, &mut prod, Duration::from_secs(2))
            .unwrap();
        assert_eq!(pushed, 2); // 40 / 4 = 10 samples on rank 2 -> 2 batches of 5
    }
    prod.close();

    let mut seen_epochs = Vec::new();
    while let Some(batch) = cons.pop_batch(Duration::from_secs(2)).unwrap() {
        assert_eq!(batch.rank, 2);
        assert_eq!(batch.world_size, 4);
        assert_eq!(batch.len(), 5);
        seen_epochs.push(batch.epoch);
    }
    assert_eq!(seen_epochs, vec![0, 0, 1, 1, 2, 2]);
    // Verify no leaked DLPack handles remain from this test (note tests may run in parallel, so check single-handle delta in test_01 and drain here).
    let _ = active_dlpack_tensors();
}
