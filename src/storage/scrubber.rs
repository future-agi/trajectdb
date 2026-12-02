//! Deep End-to-End Storage Integrity Scrubber (`VERIFY INTEGRITY`).
//!
//! Actively detects silent disk bit-rot across every on-disk structure:
//! - Columnar `.tseg` segments (magic + full-file CRC32C)
//! - Merkle-DAG packfiles `.pak` (per-chunk CRC32C + decompress + full BLAKE3 content re-hash!)
//! - Merkle-DAG node log `dag_nodes.log` (per-record CRC32C)
//! - Eval LSM `.tsst` SSTables (magic + full-file CRC32C)
//! - BM25 `.tidx` & HNSW `.thnsw` secondary indexes (CRC32C)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::codec::json::JsonValue;
use crate::codec::media::{
    decode_frame_delta_lossless, decode_raw_image_lossless, PixelFormat, IMAGE_HEADER_LEN,
    IMAGE_MAGIC, MAX_IMAGE_PIXELS,
};
use crate::crypto::aead;
use crate::crypto::blake3::Blake3Hasher;
use crate::crypto::crc32c::crc32c;
use crate::storage::columnar_seg::ColumnarSegment;
use crate::storage::fulltext::FullTextIndex;
use crate::storage::merkle_dag::{
    decode_chunk_payload, FASTCDC_MANIFEST_MAGIC, IMAGE_DELTA_ENVELOPE_MAGIC,
};
use crate::storage::vector::HnswIndex;

#[derive(Debug, Default, Clone)]
pub struct ScrubReport {
    pub segments_checked: usize,
    pub chunks_blake3_verified: usize,
    pub dag_nodes_checked: usize,
    pub eval_ssts_checked: usize,
    pub indexes_checked: usize,
    pub corruptions_found: Vec<String>,
}

impl ScrubReport {
    pub fn is_healthy(&self) -> bool {
        self.corruptions_found.is_empty()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("healthy".into(), JsonValue::Bool(self.is_healthy()));
        m.insert("segments_checked".into(), JsonValue::Int(self.segments_checked as i64));
        m.insert("chunks_blake3_verified".into(), JsonValue::Int(self.chunks_blake3_verified as i64));
        m.insert("dag_nodes_checked".into(), JsonValue::Int(self.dag_nodes_checked as i64));
        m.insert("eval_ssts_checked".into(), JsonValue::Int(self.eval_ssts_checked as i64));
        m.insert("indexes_checked".into(), JsonValue::Int(self.indexes_checked as i64));
        m.insert(
            "corruptions".into(),
            JsonValue::Array(
                self.corruptions_found
                    .iter()
                    .map(|c| JsonValue::String(c.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }

    pub fn render_ascii(&self) -> String {
        format!(
            "=== TrajectDB Deep Storage Integrity Scrub ===\n\
             Status:                  {}\n\
             Columnar .tseg checked:  {}\n\
             Chunks BLAKE3 verified:  {}\n\
             DAG nodes CRC32C checked:{}\n\
             Eval .tsst checked:      {}\n\
             Secondary indexes:       {}\n\
             Corruptions detected:    {}\n{}",
            if self.is_healthy() { "HEALTHY (0 bit-rot errors)" } else { "CORRUPTED" },
            self.segments_checked,
            self.chunks_blake3_verified,
            self.dag_nodes_checked,
            self.eval_ssts_checked,
            self.indexes_checked,
            self.corruptions_found.len(),
            if self.corruptions_found.is_empty() {
                String::new()
            } else {
                format!("Details:\n  - {}\n", self.corruptions_found.join("\n  - "))
            }
        )
    }
}

/// Scrub every file in `data_dir`, verifying CRC32C checksums and BLAKE3 chunk hashes.
pub fn scrub_directory(data_dir: &Path) -> ScrubReport {
    scrub_directory_with_key(data_dir, None)
}

/// Scrub every file in `data_dir`, using `encryption_key` when at-rest AEAD encryption is enabled.
pub fn scrub_directory_with_key(data_dir: &Path, encryption_key: Option<[u8; 32]>) -> ScrubReport {
    scrub_directory_with_keyring(data_dir, aead::KeyRing::from_optional_key(encryption_key))
}

/// Scrub every file in `data_dir` using a live rotatable KMS `KeyRing` (verifies historical & rotated key IDs!).
pub fn scrub_directory_with_keyring(data_dir: &Path, key_ring: Option<aead::KeyRing>) -> ScrubReport {
    let mut rep = ScrubReport::default();

    // 1. Scrub columnar segments (.tseg)
    let segs_dir = data_dir.join("segments");
    if let Ok(entries) = fs::read_dir(&segs_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("tseg") {
                rep.segments_checked += 1;
                if let Err(err) = ColumnarSegment::open_with_keyring(&p, key_ring.clone()) {
                    rep.corruptions_found.push(format!("{:?}: {err}", p.file_name().unwrap()));
                }
            }
        }
    }

    // 2. Scrub Merkle-DAG packfiles (CRC32C + optional KMS KeyRing decrypt + TC01/LZ4 decompress + BLAKE3 check!)
    let chunks_dir = data_dir.join("chunks");
    let mut chunk_locs: HashMap<[u8; 32], (PathBuf, u64, usize, usize)> = HashMap::new();
    let mut pending_fm01: Vec<(String, usize, [u8; 32], Vec<u8>)> = Vec::new();
    let mut pending_images: Vec<(String, usize, [u8; 32])> = Vec::new();
    if let Ok(entries) = fs::read_dir(&chunks_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("pak")
                && let Ok(mut f) = File::open(&p)
            {
                let fname = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let mut data = Vec::new();
                if f.read_to_end(&mut data).is_ok() {
                    let mut pos = 0usize;
                    while pos + 44 <= data.len() {
                        let mut stored_hash = [0u8; 32];
                        stored_hash.copy_from_slice(&data[pos..pos + 32]);
                        let raw_len =
                            u32::from_le_bytes(data[pos + 32..pos + 36].try_into().unwrap())
                                as usize;
                        let comp_len =
                            u32::from_le_bytes(data[pos + 36..pos + 40].try_into().unwrap())
                                as usize;
                        let stored_crc =
                            u32::from_le_bytes(data[pos + 40..pos + 44].try_into().unwrap());
                        let end = pos + 44 + comp_len;
                        if end > data.len() {
                            rep.corruptions_found
                                .push(format!("{fname:?}: truncated chunk at {pos}"));
                            break;
                        }
                        let comp = &data[pos + 44..end];
                        if crc32c(comp) != stored_crc {
                            rep.corruptions_found
                                .push(format!("{fname:?}: chunk CRC32C mismatch at {pos}"));
                        } else {
                            let plain_comp: std::result::Result<Vec<u8>, String> =
                                match key_ring.as_ref() {
                                    Some(kr) => {
                                        if !aead::is_aead_envelope(comp) {
                                            Err("plaintext chunk rejected while KMS KeyRing is configured".into())
                                        } else {
                                            kr.decrypt(&stored_hash, comp)
                                                .map_err(|e| format!("AEAD error: {e}"))
                                        }
                                    }
                                    None => {
                                        if aead::is_aead_envelope(comp) {
                                            Err("encrypted chunk encountered without KMS KeyRing".into())
                                        } else {
                                            Ok(comp.to_vec())
                                        }
                                    }
                                };
                            match plain_comp {
                                Err(err) => rep.corruptions_found
                                    .push(format!("{fname:?}: {err} at {pos}")),
                                Ok(comp_bytes) => match decode_chunk_payload(&comp_bytes, raw_len) {
                                    Ok(raw) => {
                                        chunk_locs
                                            .insert(stored_hash, (p.clone(), pos as u64, raw_len, comp_len));
                                        let mut h = Blake3Hasher::new();
                                        h.update(&[0x00]);
                                        h.update(&raw);
                                        if h.finalize() == stored_hash {
                                            rep.chunks_blake3_verified += 1;
                                        } else if raw.len() >= 16
                                            && &raw[..4] == FASTCDC_MANIFEST_MAGIC
                                        {
                                            pending_fm01.push((fname.clone(), pos, stored_hash, raw));
                                        } else if (raw.len() >= IMAGE_HEADER_LEN
                                            && &raw[..4] == IMAGE_MAGIC)
                                            || (raw.len() >= 46
                                                && &raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC)
                                        {
                                            pending_images.push((fname.clone(), pos, stored_hash));
                                        } else {
                                            rep.corruptions_found.push(format!(
                                                "{fname:?}: BLAKE3 bit-rot detected at offset {pos}"
                                            ));
                                        }
                                    }
                                    Err(err) => rep.corruptions_found.push(format!(
                                        "{fname:?}: chunk decode error at {pos}: {err}"
                                    )),
                                },
                            }
                        }
                        pos = end;
                    }
                }
            }
        }
    }

    // Verify FastCDC FM01 manifests (0x02 || reassembled_chunks) read-only without buffering full blob
    for (fname, pos, expected_hash, manifest) in pending_fm01 {
        let raw_len = u64::from_le_bytes(manifest[4..12].try_into().unwrap());
        let chunk_count = u32::from_le_bytes(manifest[12..16].try_into().unwrap()) as usize;
        if manifest.len() != 16 + chunk_count.saturating_mul(32) {
            rep.corruptions_found.push(format!(
                "{fname:?}: corrupt FM01 manifest size at offset {pos}"
            ));
            continue;
        }
        let mut hasher = Blake3Hasher::new();
        hasher.update(&[0x02]);
        let mut total_bytes = 0u64;
        let mut ok = true;
        for i in 0..chunk_count {
            let mut ch = [0u8; 32];
            ch.copy_from_slice(&manifest[16 + i * 32..16 + (i + 1) * 32]);
            match read_scrub_chunk(&chunk_locs, &ch, key_ring.as_ref()) {
                Ok(bytes) => {
                    total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    hasher.update(&bytes);
                }
                Err(err) => {
                    rep.corruptions_found.push(format!(
                        "{fname:?}: FM01 chunk read error at offset {pos}: {err}"
                    ));
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            if total_bytes != raw_len || hasher.finalize() != expected_hash {
                rep.corruptions_found.push(format!(
                    "{fname:?}: FM01 BLAKE3(0x02) bit-rot detected at offset {pos}"
                ));
            } else {
                rep.chunks_blake3_verified += 1;
            }
        }
    }

    // Verify TI01 / FD01 lossless images (0x03 || width || height || fmt || pixels) iteratively
    for (fname, pos, expected_hash) in pending_images {
        match verify_scrub_image(&chunk_locs, expected_hash, key_ring.as_ref()) {
            Ok(()) => rep.chunks_blake3_verified += 1,
            Err(err) => rep.corruptions_found.push(format!(
                "{fname:?}: lossless image bit-rot at offset {pos}: {err}"
            )),
        }
    }

    // 3. Scrub dag_nodes.log
    let dag_log = chunks_dir.join("dag_nodes.log");
    if let Ok(data) = fs::read(&dag_log) {
        let mut pos = 0usize;
        while pos + 109 <= data.len() {
            let rec = &data[pos..pos + 109];
            let stored = u32::from_le_bytes(rec[105..109].try_into().unwrap());
            if crc32c(&rec[0..105]) != stored {
                rep.corruptions_found.push(format!("dag_nodes.log: CRC32C error at {pos}"));
            }
            rep.dag_nodes_checked += 1;
            pos += 109;
        }
    }

    // 4. Scrub Eval LSM .tsst files
    let lsm_dir = data_dir.join("eval_lsm");
    if let Ok(entries) = fs::read_dir(&lsm_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("tsst") {
                rep.eval_ssts_checked += 1;
                match fs::read(&p) {
                    Ok(data) if data.len() >= 12 && &data[0..4] == b"TSST" => {
                        let stored = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
                        if crc32c(&data[..data.len() - 4]) != stored {
                            rep.corruptions_found.push(format!("{:?}: SSTable CRC32C mismatch", p.file_name().unwrap()));
                        }
                    }
                    _ => rep.corruptions_found.push(format!("{:?}: invalid .tsst header", p.file_name().unwrap())),
                }
            }
        }
    }

    // 5. Scrub secondary indexes
    let tidx = data_dir.join("indexes/fulltext.tidx");
    if tidx.exists() {
        rep.indexes_checked += 1;
        if let Err(err) = FullTextIndex::load(&tidx) {
            rep.corruptions_found.push(format!("fulltext.tidx: {err}"));
        }
    }
    let thnsw = data_dir.join("indexes/vectors.thnsw");
    if thnsw.exists() {
        rep.indexes_checked += 1;
        if let Err(err) = HnswIndex::load(&thnsw) {
            rep.corruptions_found.push(format!("vectors.thnsw: {err}"));
        }
    }

    rep
}

fn read_scrub_chunk(
    chunk_locs: &HashMap<[u8; 32], (PathBuf, u64, usize, usize)>,
    hash: &[u8; 32],
    key_ring: Option<&aead::KeyRing>,
) -> std::result::Result<Vec<u8>, String> {
    let Some((path, offset, raw_len, comp_len)) = chunk_locs.get(hash) else {
        return Err("missing referenced chunk".into());
    };
    let mut f = File::open(path).map_err(|e| format!("open pack: {e}"))?;
    f.seek(SeekFrom::Start(offset + 40))
        .map_err(|e| format!("seek pack: {e}"))?;
    let mut buf = vec![0u8; 4 + *comp_len];
    f.read_exact(&mut buf)
        .map_err(|e| format!("read pack: {e}"))?;
    let stored_crc = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let comp = &buf[4..];
    if crc32c(comp) != stored_crc {
        return Err("referenced chunk CRC32C mismatch".into());
    }
    let plain = match key_ring {
        Some(kr) => kr.decrypt(hash, comp).map_err(|e| format!("AEAD error: {e}"))?,
        None => comp.to_vec(),
    };
    decode_chunk_payload(&plain, *raw_len).map_err(|e| format!("{e}"))
}

fn verify_scrub_image(
    chunk_locs: &HashMap<[u8; 32], (PathBuf, u64, usize, usize)>,
    media_hash: [u8; 32],
    key_ring: Option<&aead::KeyRing>,
) -> std::result::Result<(), String> {
    let mut curr = media_hash;
    let mut delta_stack: Vec<(u32, u32, PixelFormat, Vec<u8>)> = Vec::new();
    let mut visited: HashSet<[u8; 32]> = HashSet::new();

    loop {
        if !visited.insert(curr) {
            return Err("cycle in FD01 delta chain".into());
        }
        let raw = read_scrub_chunk(chunk_locs, &curr, key_ring)?;
        if raw.len() >= IMAGE_HEADER_LEN && &raw[..4] == IMAGE_MAGIC {
            let mut img = decode_raw_image_lossless(&raw, MAX_IMAGE_PIXELS)
                .map_err(|e| format!("TI01 decode: {e}"))?;
            while let Some((w, h, fmt, td01)) = delta_stack.pop() {
                if img.width != w || img.height != h || img.format != fmt {
                    return Err("FD01 chain dimension/format mismatch".into());
                }
                img.pixels = decode_frame_delta_lossless(&img.pixels, &td01)
                    .map_err(|e| format!("TD01 decode: {e}"))?;
            }
            let mut hasher = Blake3Hasher::new();
            hasher.update(&[0x03]);
            hasher.update(&img.width.to_le_bytes());
            hasher.update(&img.height.to_le_bytes());
            hasher.update(&[img.format as u8]);
            hasher.update(&img.pixels);
            if hasher.finalize() != media_hash {
                return Err("BLAKE3(0x03) hash mismatch".into());
            }
            return Ok(());
        } else if raw.len() >= 46 && &raw[..4] == IMAGE_DELTA_ENVELOPE_MAGIC {
            if delta_stack.len() >= 32 {
                return Err("FD01 delta chain depth exceeded 32".into());
            }
            let mut prev = [0u8; 32];
            prev.copy_from_slice(&raw[4..36]);
            let width = u32::from_le_bytes(raw[37..41].try_into().unwrap());
            let height = u32::from_le_bytes(raw[41..45].try_into().unwrap());
            let fmt = PixelFormat::from_u8(raw[45])
                .ok_or_else(|| format!("unknown FD01 pixel format {}", raw[45]))?;
            delta_stack.push((width, height, fmt, raw[46..].to_vec()));
            curr = prev;
        } else {
            return Err("invalid image chunk magic".into());
        }
    }
}
