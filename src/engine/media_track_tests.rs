//! TRA-120: HTTP metadata updates merge into the stored media track header under the append
//! lock and refuse to commit when the track identity changed after authorization.
use super::*;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("tra120-track-{}", SpanId::new_random().to_hex())))
    }
    fn open(&self) -> TrajectDb {
        let mut config = DbConfig::new(&self.0);
        config.wal_sync_mode = SyncMode::Buffered;
        TrajectDb::open(config).unwrap()
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn parse(body: &str) -> JsonValue {
    crate::codec::json::parse(body).unwrap()
}

#[test]
fn tra120_recheck_media_track_before_committing_metadata() {
    let dir = Directory::new();
    let db = dir.open();
    let fields = parse(r#"{"track_id":"talk","track_name":"edited"}"#);
    let edit = || MediaTrack::from_json(&fields).unwrap();
    let first = db.save_media_track(edit(), Some((&fields, None))).unwrap();
    let expected = db.get_media_track_meta("talk").unwrap();
    // Another creator already installed the record.
    assert!(matches!(
        db.save_media_track(edit(), Some((&fields, None))),
        Err(DbError::Conflict(_))
    ));
    let mut replacement = first;
    replacement.session_id = "next-session".into();
    replacement.track_name = "current".into();
    db.create_media_track(replacement).unwrap();
    assert!(matches!(
        db.save_media_track(edit(), Some((&fields, Some(&expected)))),
        Err(DbError::Conflict(_))
    ));
    let current = db.get_media_track_meta("talk").unwrap();
    assert_eq!(current.track_name, "current");
    assert_eq!(current.session_id, "next-session");
    let saved = db
        .save_media_track(edit(), Some((&fields, Some(&current))))
        .unwrap();
    assert_eq!(saved.track_name, "edited");
    assert_eq!(saved.session_id, "next-session");
}

#[test]
fn tra120_metadata_update_keeps_appended_chunks_counters_and_keyframe() {
    let dir = Directory::new();
    let db = dir.open();
    let create =
        parse(r#"{"track_id":"screen","modality":"SCREEN","codec":"rgb24","width":64,"height":64}"#);
    db.save_media_track(MediaTrack::from_json(&create).unwrap(), Some((&create, None)))
        .unwrap();
    let frame: Vec<u8> = (0..12_288).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
    let first = db.append_media_chunk("screen", 0, 33, &frame, None, None).unwrap();
    db.append_media_chunk("screen", 33, 66, &frame, None, None)
        .unwrap();
    let before = db.get_media_track_meta("screen").unwrap();
    assert_eq!(before.last_keyframe_hash, Some(first.blob_hash));
    assert_eq!(before.dedup_chunks, 1);

    // Only the named field changes. The parsed defaults for the other fields are not written.
    let fields = parse(r#"{"track_id":"screen","track_name":"demo"}"#);
    let saved = db
        .save_media_track(MediaTrack::from_json(&fields).unwrap(), Some((&fields, Some(&before))))
        .unwrap();
    let mut expected = before.clone();
    expected.track_name = "demo".into();
    assert_eq!(saved, expected);
    assert_eq!(db.get_media_track_meta("screen").unwrap(), expected);
    assert_eq!(db.get_media_track("screen").unwrap().chunks.len(), 2);

    // A full Rust track still replaces the stored header.
    let mut replacement = MediaTrack::from_json(&create).unwrap();
    replacement.trace_id = before.trace_id;
    db.create_media_track(replacement).unwrap();
    let replaced = db.get_media_track_meta("screen").unwrap();
    assert_eq!(replaced.last_keyframe_hash, None);
    assert_eq!(replaced.dedup_chunks, 0);
}
