//! Local Merkle VACUUM keeps every base frame a surviving image needs, also
//! through delta chains and legacy solid blocks. A writer repairs only a torn
//! final standalone pin record; a reader leaves the file untouched.
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use trajectdb::codec::compress::CompressionCodec;
use trajectdb::codec::json::JsonValue;
use trajectdb::codec::media::PixelFormat;
use trajectdb::model::ids::{Hash256, Rng64, SpanId, TraceId};
use trajectdb::multimodal::MediaAsset;
use trajectdb::storage::merkle_dag::{MerkleDagStore, build_precompressed_solid_block};
use trajectdb::storage::wal::{WalEntry, WalRecordType};
use trajectdb::{DbConfig, DbError, Result, TrajectDb};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("reclaim_deps_{}", SpanId::new_random())))
    }

    fn open(&self) -> Result<TrajectDb> {
        TrajectDb::open_path(&self.0)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn reference(lsn: u64, owner: &str, hash: Hash256) -> Result<WalEntry> {
    let mut asset = MediaAsset::from_json(&JsonValue::Object(Default::default()))?;
    asset.trace_id = TraceId::new_random();
    asset.user_id = owner.into();
    asset.blob_hash = hash;
    Ok(WalEntry {
        lsn,
        record_type: WalRecordType::MediaAsset,
        payload: asset.encode_bin(),
    })
}

fn random_rgba() -> Vec<u8> {
    let mut rng = Rng64::from_seed(9347);
    (0..2048)
        .flat_map(|_| rng.next_u64().to_le_bytes())
        .collect()
}

fn reclaimed(db: &TrajectDb) -> Result<()> {
    assert_eq!(
        db.vacuum()?
            .get("merkle_reclaim")
            .and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    Ok(())
}

#[test]
fn unpinned_delta_chain_survives_two_sweeps_and_reopen() -> Result<()> {
    let f = Fixture::new();
    // The low-level writer models a pre-upgrade image store without
    // independent uploads. Only the replicated MediaAsset rows own frames.
    let chunks = f.0.join("chunks");
    let mut writer = MerkleDagStore::open(&chunks)?;
    let mut pixels = random_rgba();
    let a = writer.put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &pixels, None)?;
    pixels[13] ^= 0xff;
    let b =
        writer.put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &pixels, Some(&a.media_hash))?;
    pixels[71] ^= 0xff;
    let c =
        writer.put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &pixels, Some(&b.media_hash))?;
    assert!(!a.is_delta && b.is_delta && c.is_delta);
    writer.flush_local_batch(true)?;
    drop(writer);
    assert!(!chunks.join("standalone.refs").exists());
    let db = f.open()?;
    // The surviving delta decodes through both erased frames, which stay
    // hidden from direct reads.
    let verify = |db: &TrajectDb| -> Result<()> {
        let image = db.get_raw_image_lossless(&c.media_hash, 4096)?.unwrap();
        assert_eq!(image.pixels, pixels);
        for hash in [a.media_hash, b.media_hash] {
            assert!(db.read_multimodal_blob(hash).is_err());
        }
        Ok(())
    };
    db.apply_replicated_wal_entries(vec![
        reference(1, "alice", a.media_hash)?,
        reference(2, "alice", b.media_hash)?,
        reference(3, "bob", c.media_hash)?,
    ])?;
    db.delete_user_data("alice")?;
    verify(&db)?;
    reclaimed(&db)?;
    verify(&db)?;
    drop(db);
    // Rescued frames keep their standalone image encoding.
    let repacked = MerkleDagStore::open(&chunks)?;
    for hash in [a.media_hash, b.media_hash, c.media_hash] {
        assert_eq!(repacked.chunk_codec(hash)?, Some(CompressionCodec::Raw));
    }
    drop(repacked);
    let db = f.open()?;
    verify(&db)?;
    // A second sweep over the repacked generation keeps the chain as well.
    db.apply_replicated_wal_entries(vec![reference(4, "new", a.media_hash)?])?;
    db.delete_user_data("new")?;
    reclaimed(&db)?;
    drop(db);
    let db = f.open()?;
    verify(&db)?;
    let report = db.verify_integrity()?;
    assert!(report.is_healthy(), "{report:?}");
    Ok(())
}

#[test]
fn legacy_solid_delta_keeps_its_standalone_base() -> Result<()> {
    // Reproduce an older repack that moved a rescued FD01 into a solid
    // block. The base is the sole purge candidate, in a separate record.
    let source = Fixture::new();
    let mut writer = MerkleDagStore::open(&source.0)?;
    let pixels = random_rgba();
    let a = writer.put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &pixels, None)?;
    // Exercise the non-manifest size path: FM01-sized entries were already
    // inspected before this fix.
    let mut found = None;
    for flip in 5..64 {
        let mut next = pixels.clone();
        next[flip] ^= 0xff;
        let b =
            writer.put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &next, Some(&a.media_hash))?;
        assert!(b.is_delta);
        let delta = writer.read_blob(b.media_hash)?;
        if delta.len() % 32 != 16 {
            found = Some((b, delta, next));
            break;
        }
    }
    let (b, delta, pixels) = found.expect("a delta outside the FM01 size class");
    writer.flush_local_batch(true)?;
    let block = build_precompressed_solid_block(&[(b.media_hash, delta)], 1, None)?;
    let f = Fixture::new();
    let mut legacy = MerkleDagStore::open(f.0.join("chunks"))?;
    legacy.commit_passthrough_chunks(vec![(a.media_hash, writer.read_blob(a.media_hash)?)])?;
    legacy.commit_precompressed_solid_blocks(vec![block], 0, 0, 0)?;
    legacy.flush_local_batch(true)?;
    assert_eq!(
        legacy.chunk_codec(b.media_hash)?,
        Some(CompressionCodec::Zstd)
    );
    drop(legacy);
    drop(writer);
    let db = f.open()?;
    db.apply_replicated_wal_entries(vec![
        reference(1, "alice", a.media_hash)?,
        reference(2, "bob", b.media_hash)?,
    ])?;
    db.delete_user_data("alice")?;
    reclaimed(&db)?;
    drop(db);
    let db = f.open()?;
    assert_eq!(
        db.get_raw_image_lossless(&b.media_hash, 4096)?
            .unwrap()
            .pixels,
        pixels
    );
    assert!(db.read_multimodal_blob(a.media_hash).is_err());
    Ok(())
}

#[test]
fn repair_only_an_incomplete_last_standalone_pin_and_keep_later_appends() -> Result<()> {
    // A full record with a failed checksum and a short record.
    for tail in [vec![0u8; 36], vec![0u8; 9]] {
        let f = Fixture::new();
        let db = f.open()?;
        let keep = db.intern_multimodal_blob(b"kept independently")?;
        db.flush()?;
        drop(db);
        let path = f.0.join("chunks/standalone.refs");
        let original = fs::read(&path)?;
        assert_eq!(original.len(), 36);
        fs::OpenOptions::new()
            .append(true)
            .open(&path)?
            .write_all(&tail)?;
        let ro = TrajectDb::open(DbConfig::new(&f.0).with_read_only(true))?;
        assert_eq!(ro.read_multimodal_blob(keep)?, b"kept independently");
        assert_eq!(
            fs::metadata(&path)?.len() as usize,
            original.len() + tail.len()
        );
        drop(ro);
        let db = f.open()?;
        assert_eq!(fs::read(&path)?, original);
        let next = db.intern_multimodal_blob(b"another pin")?;
        db.flush()?;
        drop(db);
        let db = f.open()?;
        db.apply_replicated_wal_entries(vec![
            reference(1, "alice", keep)?,
            reference(2, "alice", next)?,
        ])?;
        db.delete_user_data("alice")?;
        db.vacuum()?;
        assert_eq!(db.read_multimodal_blob(keep)?, b"kept independently");
        assert_eq!(db.read_multimodal_blob(next)?, b"another pin");
    }
    Ok(())
}

#[test]
fn standalone_interior_corruption_and_bad_purge_journal_still_fail() -> Result<()> {
    let f = Fixture::new();
    let db = f.open()?;
    db.intern_multimodal_blob(b"kept")?;
    db.flush()?;
    drop(db);
    let pins = f.0.join("chunks/standalone.refs");
    let valid = fs::read(&pins)?;
    let mut damaged = vec![0; 36];
    damaged.extend_from_slice(&valid);
    fs::write(&pins, &damaged)?;
    assert!(matches!(f.open(), Err(DbError::Corruption(_))));
    assert_eq!(fs::read(&pins)?, damaged);
    fs::write(&pins, valid)?;
    fs::write(f.0.join("chunks/purge.pending"), [0u8; 36])?;
    assert!(matches!(f.open(), Err(DbError::Corruption(_))));
    Ok(())
}
