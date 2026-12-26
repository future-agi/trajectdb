//! Purge visibility across a local Merkle VACUUM. An erased image frame that
//! survives only as the FD01 base of a retained delta stays unreadable after
//! the sweep and after reopen, until its last dependent delta is erased too.
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::codec::media::PixelFormat;
use trajectdb::model::ids::{Hash256, Rng64, SpanId, TraceId};
use trajectdb::multimodal::MediaAsset;
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::wal::{WalEntry, WalRecordType};
use trajectdb::{Result, TrajectDb};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("purge_visibility_{}", SpanId::new_random())))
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

fn media_row(lsn: u64, owner: &str, hash: Hash256) -> Result<WalEntry> {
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

#[test]
fn erased_delta_base_stays_hidden_across_vacuum_and_reopen() -> Result<()> {
    let f = Fixture::new();
    // Model a store written before independent uploads were pinned. The
    // low-level writer adds no standalone pin, so only the replicated
    // MediaAsset rows own the two frames.
    let chunks = f.0.join("chunks");
    let journal = chunks.join("purge.pending");
    let mut writer = MerkleDagStore::open(&chunks)?;
    let mut rng = Rng64::from_seed(9347);
    let mut pixels: Vec<u8> = (0..2048)
        .flat_map(|_| rng.next_u64().to_le_bytes())
        .collect();
    let base = writer.put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &pixels, None)?;
    pixels[13] ^= 0xff;
    let delta = writer.put_raw_image_lossless(
        64,
        64,
        PixelFormat::Rgba8,
        &pixels,
        Some(&base.media_hash),
    )?;
    assert!(!base.is_delta && delta.is_delta);
    writer.flush_local_batch(true)?;
    drop(writer);
    assert!(!chunks.join("standalone.refs").exists());

    let db = f.open()?;
    db.apply_replicated_wal_entries(vec![
        media_row(1, "alice", base.media_hash)?,
        media_row(2, "bob", delta.media_hash)?,
    ])?;
    let decodes = |db: &TrajectDb| -> Result<()> {
        let image = db.get_raw_image_lossless(&delta.media_hash, 4096)?.unwrap();
        assert_eq!(image.pixels, pixels);
        assert!(db.read_multimodal_blob(delta.media_hash).is_ok());
        Ok(())
    };
    // Neither the blob read nor the image route may circumvention the erasure.
    let hidden = |db: &TrajectDb| -> Result<()> {
        assert!(db.read_multimodal_blob(base.media_hash).is_err());
        assert!(db.get_raw_image_lossless(&base.media_hash, 4096)?.is_none());
        Ok(())
    };
    decodes(&db)?;
    // Positive control: the base is readable before the erasure.
    assert!(db.read_multimodal_blob(base.media_hash).is_ok());
    db.delete_user_data("alice")?;
    decodes(&db)?;
    hidden(&db)?;
    assert_eq!(
        db.vacuum()?
            .get("merkle_reclaim")
            .and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    // The base survives physically as the delta's FD01 dependency. Only the
    // purge journal of the replacement generation keeps it hidden.
    decodes(&db)?;
    hidden(&db)?;
    drop(db);
    assert!(journal.is_file());
    let repacked = MerkleDagStore::open(&chunks)?;
    assert!(repacked.read_blob(base.media_hash).is_ok());
    drop(repacked);
    let db = f.open()?;
    decodes(&db)?;
    hidden(&db)?;

    // Once the delta is erased as well, the next sweep retains neither frame
    // and publishes the replacement generation without a journal.
    db.delete_user_data("bob")?;
    assert!(db.read_multimodal_blob(delta.media_hash).is_err());
    assert_eq!(
        db.vacuum()?
            .get("merkle_reclaim")
            .and_then(JsonValue::as_str),
        Some("reclaimed_local")
    );
    drop(db);
    assert!(!journal.exists());
    let db = f.open()?;
    for hash in [base.media_hash, delta.media_hash] {
        assert!(db.read_multimodal_blob(hash).is_err());
    }
    let report = db.verify_integrity()?;
    assert!(report.is_healthy(), "{report:?}");
    Ok(())
}
