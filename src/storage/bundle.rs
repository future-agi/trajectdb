//! Atomic Portable Single-File `.tdb` Container (`TDB1` — "SQLite for AI Agents").
//!
//! Packs any TrajectDB database directory (`.tseg` columnar segments, `.tidx` FST indexes,
//! `.pak` Merkle-DAG packs, `.tsst` Eval LSM SSTs, `.tivf`/`.thnsw` vector indexes, manifests)
//! into a **single portable, BLAKE3-verified, Zstd-LDM compressed `.tdb` file** that can be
//! emailed, checked into Git LFS, uploaded to S3/GCS as a single artifact, or opened directly
//! in-process via `trajectdb.open("./agent.tdb")`!
//!
//! Binary layout (`TDB1`):
//! - `[0..4]`   magic `b"TDB1"`
//! - `[4..8]`   format version `u32 = 1`
//! - `[8..12]`  flags `u32 = 0`
//! - `[12..16]` file_count `u32`
//! - `[16..24]` raw_archive_bytes `u64`
//! - `[24..32]` compressed_payload_bytes `u64`
//! - `[32..32+comp]` Zstd-LDM compressed stream of `[u16 rel_path_len][utf8_posix_path][u64 data_len][raw_bytes]`
//! - `[last 36 bytes]` `blake3_digest[32]` (BLAKE3 over header + compressed payload) + `b"TDB1"`

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::crypto::blake3::Blake3Hasher;
use crate::error::{DbError, Result};

pub const TDB1_MAGIC: &[u8; 4] = b"TDB1";
pub const TDB1_VERSION: u32 = 1;
pub const TDB1_HEADER_BYTES: usize = 32;
pub const TDB1_TRAILER_BYTES: usize = 36;
const MAX_TDB1_RAW_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB safety cap

static TDB_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Summary returned by [`pack_dir_to_tdb`] and [`unpack_tdb_to_dir`].
#[derive(Debug, Clone, PartialEq)]
pub struct BundleStats {
    pub file_count: usize,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub ratio: f64,
    pub blake3_hex: String,
}

/// Atomically pack a TrajectDB directory into a single BLAKE3-verified, Zstd-LDM `.tdb` file.
pub fn pack_dir_to_tdb(src_dir: impl AsRef<Path>, out_tdb: impl AsRef<Path>) -> Result<BundleStats> {
    let src_dir = src_dir.as_ref();
    let out_tdb = out_tdb.as_ref();
    if !src_dir.is_dir() {
        return Err(DbError::InvalidArgument(format!(
            "source path '{}' is not a directory",
            src_dir.display()
        )));
    }

    let mut rel_files: Vec<(String, PathBuf)> = Vec::new();
    collect_files_sorted(src_dir, src_dir, &mut rel_files)?;
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut raw_stream: Vec<u8> = Vec::new();
    let mut total_raw_data: u64 = 0;
    for (rel_posix, abs_path) in &rel_files {
        let path_bytes = rel_posix.as_bytes();
        if path_bytes.len() > u16::MAX as usize {
            return Err(DbError::InvalidArgument(format!(
                "path too long for TDB1 archive: {rel_posix}"
            )));
        }
        let data = fs::read(abs_path)?;
        total_raw_data = total_raw_data.saturating_add(data.len() as u64);
        raw_stream.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        raw_stream.extend_from_slice(path_bytes);
        raw_stream.extend_from_slice(&(data.len() as u64).to_le_bytes());
        raw_stream.extend_from_slice(&data);
    }

    let raw_archive_bytes = raw_stream.len() as u64;
    let compressed = if raw_stream.is_empty() {
        Vec::new()
    } else if raw_stream.len() >= 128 * 1024 {
        let mut comp = zstd::bulk::Compressor::new(6)
            .map_err(|e| DbError::Codec(format!("TDB1 Zstd init: {e}")))?;
        let _ = comp.set_parameter(zstd::zstd_safe::CParameter::EnableLongDistanceMatching(true));
        let _ = comp.set_parameter(zstd::zstd_safe::CParameter::WindowLog(25));
        comp.compress(&raw_stream)
            .map_err(|e| DbError::Codec(format!("TDB1 Zstd-LDM compress: {e}")))?
    } else {
        zstd::bulk::compress(&raw_stream, 6)
            .map_err(|e| DbError::Codec(format!("TDB1 Zstd compress: {e}")))?
    };

    let mut header = [0u8; TDB1_HEADER_BYTES];
    header[0..4].copy_from_slice(TDB1_MAGIC);
    header[4..8].copy_from_slice(&TDB1_VERSION.to_le_bytes());
    header[8..12].copy_from_slice(&0u32.to_le_bytes());
    header[12..16].copy_from_slice(&(rel_files.len() as u32).to_le_bytes());
    header[16..24].copy_from_slice(&raw_archive_bytes.to_le_bytes());
    header[24..32].copy_from_slice(&(compressed.len() as u64).to_le_bytes());

    let mut hasher = Blake3Hasher::new();
    hasher.update(&header);
    hasher.update(&compressed);
    let digest = hasher.finalize();

    if let Some(parent) = out_tdb.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let seq = TDB_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = out_tdb.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    let write_res: Result<()> = (|| {
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&header)?;
            f.write_all(&compressed)?;
            f.write_all(&digest)?;
            f.write_all(TDB1_MAGIC)?;
            f.sync_data()?;
        }
        fs::rename(&tmp_path, out_tdb)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Some(parent) = out_tdb.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = File::open(parent).and_then(|d| d.sync_all());
    }

    let final_bytes = (TDB1_HEADER_BYTES + compressed.len() + TDB1_TRAILER_BYTES) as u64;
    let ratio = if final_bytes > 0 {
        total_raw_data as f64 / final_bytes as f64
    } else {
        1.0
    };
    Ok(BundleStats {
        file_count: rel_files.len(),
        raw_bytes: total_raw_data,
        compressed_bytes: final_bytes,
        ratio,
        blake3_hex: bytes_to_hex(&digest),
    })
}

/// Verify cryptographic BLAKE3 integrity and unpack a single-file `.tdb` container into `dst_dir`.
pub fn unpack_tdb_to_dir(tdb_path: impl AsRef<Path>, dst_dir: impl AsRef<Path>) -> Result<BundleStats> {
    let tdb_path = tdb_path.as_ref();
    let dst_dir = dst_dir.as_ref();
    let mut buf = Vec::new();
    File::open(tdb_path)?.read_to_end(&mut buf)?;

    if buf.len() < TDB1_HEADER_BYTES + TDB1_TRAILER_BYTES {
        return Err(DbError::Corruption("truncated .tdb file".into()));
    }
    if &buf[0..4] != TDB1_MAGIC || &buf[buf.len() - 4..] != TDB1_MAGIC {
        return Err(DbError::Corruption("invalid .tdb magic bytes".into()));
    }
    let version = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    if version != TDB1_VERSION {
        return Err(DbError::Corruption(format!(
            "unsupported .tdb version {version}"
        )));
    }
    let flags = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if flags != 0 {
        return Err(DbError::Corruption(format!(
            "unsupported .tdb flags 0x{flags:08x}"
        )));
    }
    let file_count = u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize;
    let raw_archive_bytes = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let comp_bytes = u64::from_le_bytes(buf[24..32].try_into().unwrap());
    let expected_total = (TDB1_HEADER_BYTES as u64)
        .checked_add(comp_bytes)
        .and_then(|v| v.checked_add(TDB1_TRAILER_BYTES as u64))
        .ok_or_else(|| DbError::Corruption(".tdb header length overflow".into()))?;
    if expected_total != buf.len() as u64 {
        return Err(DbError::Corruption(format!(
            ".tdb length mismatch: header claims {expected_total}B, file is {}B",
            buf.len()
        )));
    }
    if raw_archive_bytes > MAX_TDB1_RAW_BYTES {
        return Err(DbError::Corruption("oversized .tdb raw payload".into()));
    }

    let comp_usize = usize::try_from(comp_bytes)
        .map_err(|_| DbError::Corruption(".tdb compressed length overflow".into()))?;
    let payload_end = TDB1_HEADER_BYTES
        .checked_add(comp_usize)
        .ok_or_else(|| DbError::Corruption(".tdb payload end overflow".into()))?;
    let stored_digest = &buf[payload_end..payload_end + 32];
    let mut hasher = Blake3Hasher::new();
    hasher.update(&buf[..payload_end]);
    let computed = hasher.finalize();
    if computed.as_slice() != stored_digest {
        return Err(DbError::Corruption(
            ".tdb BLAKE3 integrity verification failed (file corrupted or tampered)".into(),
        ));
    }

    let raw_archive_usize = usize::try_from(raw_archive_bytes)
        .map_err(|_| DbError::Corruption(".tdb raw_archive_bytes exceeds usize".into()))?;
    let raw_stream = if raw_archive_usize == 0 {
        Vec::new()
    } else {
        let dec = crate::codec::compress::zstd_decompress_bounded(
            &buf[TDB1_HEADER_BYTES..payload_end],
            raw_archive_usize,
        )
        .map_err(|e| DbError::Corruption(format!(".tdb Zstd decode failed: {e}")))?;
        if dec.len() != raw_archive_usize {
            return Err(DbError::Corruption(format!(
                ".tdb Zstd decoded len {} != declared {raw_archive_usize}",
                dec.len()
            )));
        }
        dec
    };

    if let Ok(meta) = fs::symlink_metadata(dst_dir)
        && meta.file_type().is_symlink()
    {
        return Err(DbError::Corruption(format!(
            "refusing to unpack .tdb into symlink directory '{}'",
            dst_dir.display()
        )));
    }
    fs::create_dir_all(dst_dir)?;
    let mut pos = 0usize;
    let mut extracted = 0usize;
    let mut total_raw_data = 0u64;
    for _ in 0..file_count {
        let plen_end = pos
            .checked_add(2)
            .ok_or_else(|| DbError::Corruption("overflow in .tdb path len".into()))?;
        if plen_end > raw_stream.len() {
            return Err(DbError::Corruption("truncated .tdb entry path len".into()));
        }
        let plen = u16::from_le_bytes(raw_stream[pos..plen_end].try_into().unwrap()) as usize;
        pos = plen_end;
        let path_end = pos
            .checked_add(plen)
            .ok_or_else(|| DbError::Corruption("overflow in .tdb path".into()))?;
        let dlen_end = path_end
            .checked_add(8)
            .ok_or_else(|| DbError::Corruption("overflow in .tdb data len".into()))?;
        if dlen_end > raw_stream.len() {
            return Err(DbError::Corruption("truncated .tdb entry header".into()));
        }
        let rel_str = std::str::from_utf8(&raw_stream[pos..path_end])
            .map_err(|e| DbError::Corruption(format!("invalid UTF-8 path in .tdb: {e}")))?;
        let dlen_u64 = u64::from_le_bytes(raw_stream[path_end..dlen_end].try_into().unwrap());
        let dlen = usize::try_from(dlen_u64)
            .map_err(|_| DbError::Corruption("overflow in .tdb entry data length".into()))?;
        pos = dlen_end;
        let data_end = pos
            .checked_add(dlen)
            .ok_or_else(|| DbError::Corruption("overflow in .tdb entry data end".into()))?;
        if data_end > raw_stream.len() {
            return Err(DbError::Corruption("truncated .tdb entry data".into()));
        }
        let safe_rel = sanitize_relative_path(rel_str)?;
        // Reject any pre-existing symlink at any ancestor directory or final destination file!
        let mut cur = dst_dir.to_path_buf();
        let comps: Vec<_> = safe_rel.components().collect();
        for (ci, comp) in comps.iter().enumerate() {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(DbError::Corruption(format!(
                            "refusing to unpack .tdb through pre-existing symlink '{}'",
                            cur.display()
                        )));
                    }
                    if ci + 1 < comps.len() && !meta.is_dir() {
                        return Err(DbError::Corruption(format!(
                            "non-directory path component '{}' while unpacking .tdb",
                            cur.display()
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if ci + 1 < comps.len() {
                        fs::create_dir(&cur)?;
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        fs::write(&cur, &raw_stream[pos..data_end])?;
        pos = data_end;
        total_raw_data = total_raw_data.saturating_add(dlen as u64);
        extracted += 1;
    }
    if pos != raw_stream.len() {
        return Err(DbError::Corruption(format!(
            ".tdb archive has {} unexpected trailing bytes",
            raw_stream.len() - pos
        )));
    }

    let file_bytes = buf.len() as u64;
    let ratio = if file_bytes > 0 {
        total_raw_data as f64 / file_bytes as f64
    } else {
        1.0
    };
    Ok(BundleStats {
        file_count: extracted,
        raw_bytes: total_raw_data,
        compressed_bytes: file_bytes,
        ratio,
        blake3_hex: bytes_to_hex(&computed),
    })
}

fn collect_files_sorted(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    let mut entries: Vec<(PathBuf, bool)> = Vec::new();
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let ftype = ent.file_type()?;
        // Never follow symlinks (prevents infinite cycles and host file exfiltration!).
        if ftype.is_symlink() {
            continue;
        }
        let p = ent.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            // Skip transient lock/tmp files so bundles stay clean & atomic.
            if name.ends_with(".tmp")
                || name.contains(".tmp.")
                || name.ends_with(".lock")
                || name == ".DS_Store"
            {
                continue;
            }
        }
        if ftype.is_dir() || ftype.is_file() {
            entries.push((p, ftype.is_dir()));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (p, is_dir) in entries {
        if is_dir {
            collect_files_sorted(root, &p, out)?;
        } else {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| DbError::Io(std::io::Error::other(e.to_string())))?;
            let mut parts = Vec::new();
            for comp in rel.components() {
                if let Component::Normal(os) = comp {
                    parts.push(os.to_string_lossy().into_owned());
                }
            }
            if !parts.is_empty() {
                out.push((parts.join("/"), p));
            }
        }
    }
    Ok(())
}

fn sanitize_relative_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') {
        return Err(DbError::Corruption(format!(
            "illegal absolute path in .tdb archive: '{rel}'"
        )));
    }
    let mut out = PathBuf::new();
    for part in rel.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.contains('\\')
            || part.contains(':')
            || part.contains('\0')
        {
            return Err(DbError::Corruption(format!(
                "illegal path traversal component in .tdb archive: '{rel}'"
            )));
        }
        out.push(part);
    }
    Ok(out)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::SpanId;

    #[test]
    fn test_tdb1_pack_unpack_blake3_and_tamper_rejection() {
        let root = std::env::temp_dir().join(format!("tdb_bundle_{}", SpanId::new_random().to_hex()));
        let src = root.join("src_db");
        let dst = root.join("dst_db");
        let tdb = root.join("agent.tdb");
        fs::create_dir_all(src.join("segments")).unwrap();
        fs::write(src.join("MANIFEST"), b"seg=seg_00000001.tseg\n").unwrap();
        fs::write(
            src.join("segments").join("seg_00000001.tseg"),
            b"repetitive agent telemetry payload ".repeat(500),
        )
        .unwrap();

        let pstats = pack_dir_to_tdb(&src, &tdb).unwrap();
        assert_eq!(pstats.file_count, 2);
        assert!(pstats.ratio > 5.0, "expected strong compression ratio, got {}", pstats.ratio);

        let ustats = unpack_tdb_to_dir(&tdb, &dst).unwrap();
        assert_eq!(ustats.file_count, 2);
        assert_eq!(ustats.blake3_hex, pstats.blake3_hex);
        assert_eq!(
            fs::read(src.join("segments").join("seg_00000001.tseg")).unwrap(),
            fs::read(dst.join("segments").join("seg_00000001.tseg")).unwrap()
        );

        // Flip 1 byte -> BLAKE3 tamper detection MUST reject!
        let mut raw = fs::read(&tdb).unwrap();
        raw[TDB1_HEADER_BYTES] ^= 0xFF;
        fs::write(&tdb, raw).unwrap();
        assert!(unpack_tdb_to_dir(&tdb, &dst).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
