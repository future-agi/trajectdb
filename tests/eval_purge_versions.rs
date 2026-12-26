use std::path::PathBuf;

use trajectdb::codec::json;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::Result;
use trajectdb::memory::MemoryRecord;
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::TraceId;
use trajectdb::multimodal::{ComputerAction, MediaAsset, MediaTrack, VoiceSession, VoiceTurn};
use trajectdb::storage::wal::{SyncMode, WalEntry, WalRecordType, WriteAheadLog};

const FUTURE: u64 = 4_102_444_800_000_000_000;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("eval_purge_{}", TraceId::new_random().to_hex())))
    }

    fn open(&self) -> Result<TrajectDb> {
        TrajectDb::open(DbConfig::new(&self.0))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn memory(id: &str, user: &str) -> Result<MemoryRecord> {
    MemoryRecord::from_json(&json::parse(&format!(
        r#"{{"memory_id":"{id}","user_id":"{user}","content":"likes tea"}}"#
    ))?)
}

fn check_memories(db: &TrajectDb, count: usize) -> Result<()> {
    let rows = db.query("SELECT memory_id FROM memories WHERE user_id = 'u1'")?.rows;
    assert_eq!(rows.len(), count);
    if count == 1 {
        assert_eq!(rows[0][0].as_str(), Some("new-consent"));
    }
    assert_eq!(db.recall_memories("tea", Some("u1"), None, 10)?.len(), count);
    let other = db.query("SELECT memory_id FROM memories WHERE user_id = 'u2'")?;
    assert_eq!(other.rows.len(), 1);
    assert_eq!(other.rows[0][0].as_str(), Some("unrelated"));
    Ok(())
}

fn delete_memories(flush_first: bool) -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    let mut future = memory("m-future", "u1")?;
    future.recorded_ns = FUTURE;
    db.put_memory(future)?;
    db.put_memory(memory("m-now", "u1")?)?;
    db.put_memory(memory("unrelated", "u2")?)?;
    if flush_first {
        db.query("VACUUM")?;
    }
    check_memories(&db, 2)?;
    let deleted = db.query("DELETE USER 'u1'")?;
    assert_eq!(deleted.rows[0][3].as_i64(), Some(2));
    check_memories(&db, 0)?;
    drop(db);
    let db = dir.open()?;
    check_memories(&db, 0)?;
    db.query("VACUUM")?;
    check_memories(&db, 0)?;
    drop(db);
    let db = dir.open()?;
    check_memories(&db, 0)?;
    assert_eq!(db.query("DELETE USER 'u1'")?.rows[0][3].as_i64(), Some(0));
    check_memories(&db, 0)?;
    db.put_memory(memory("new-consent", "u1")?)?;
    check_memories(&db, 1)?;
    // Flush the new key to an SST without pruning the earlier purge from the WAL.
    db.compact_eval_lsm()?;
    drop(db);
    check_memories(&dir.open()?, 1)
}

#[test]
fn delete_user_counts_ordinary_memory_and_allows_new_consent() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    db.put_memory(memory("m-now", "u1")?)?;
    db.put_memory(memory("unrelated", "u2")?)?;
    assert_eq!(db.recall_memories("tea", Some("u1"), None, 10)?.len(), 1);
    assert_eq!(db.query("DELETE USER 'u1'")?.rows[0][3].as_i64(), Some(1));
    assert!(db.recall_memories("tea", Some("u1"), None, 10)?.is_empty());
    db.put_memory(memory("new-consent", "u1")?)?;
    check_memories(&db, 1)?;
    db.compact_eval_lsm()?;
    drop(db);
    check_memories(&dir.open()?, 1)
}

#[test]
fn delete_user_beats_future_memtable_version() -> Result<()> {
    delete_memories(false)
}

#[test]
fn delete_user_beats_future_sst_version() -> Result<()> {
    delete_memories(true)
}

fn put_overlays(db: &TrajectDb, tid: TraceId) -> Result<()> {
    let mut m = memory("linked", "u1")?;
    m.source_trace_id = Some(tid);
    m.recorded_ns = FUTURE;
    db.put_memory(m)?;
    let row = json::parse(&format!(
        r#"{{"trace_id":"{}","user_id":"u1","timestamp_ns":{FUTURE},
            "end_ns":{FUTURE},"speech_end_ns":{FUTURE},"start_ns":{FUTURE},
            "track_id":"track-1","chunks":[{{"timestamp_ns":{FUTURE},"chunk_index":0}}]}}"#,
        tid.to_hex()
    ))?;
    db.put_media_blob(b"asset", MediaAsset::from_json(&row)?)?;
    db.put_computer_action(ComputerAction::from_json(&row)?)?;
    db.put_voice_session(VoiceSession::from_json(&row)?)?;
    db.put_voice_turn(VoiceTurn::from_json(&row)?)?;
    db.create_media_track(MediaTrack::from_json(&row)?)?;
    Ok(())
}

fn check_overlays(db: &TrajectDb, expected: i64) -> Result<()> {
    for table in ["memories", "voice_sessions", "voice_turns", "media_assets", "computer_actions", "media_tracks"] {
        let result = db.query(&format!("SELECT count() FROM {table}"))?;
        assert_eq!(result.rows[0][0].as_i64(), Some(expected), "{table}");
    }
    let snapshot = db.export_keyed_tables_json()?.unwrap_or_default();
    assert_eq!(snapshot.contains("track-1:0000000000"), expected == 1);
    Ok(())
}

#[test]
fn delete_user_removes_future_media_and_voice_including_chunks() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    put_overlays(&db, TraceId::new_random())?;
    db.query("VACUUM")?;
    check_overlays(&db, 1)?;
    let deleted = db.query("DELETE USER 'u1'")?;
    assert_eq!(deleted.rows[0][3].as_i64(), Some(6));
    check_overlays(&db, 0)?;
    db.query("VACUUM")?;
    check_overlays(&db, 0)?;
    drop(db);
    check_overlays(&dir.open()?, 0)
}

fn score(tid: TraceId) -> Result<EvalScore> {
    let sc = EvalScore::from_json(&json::parse(&format!(
        r#"{{"trace_id":"{}","name":"helpfulness","value":0.9,"created_at":"2100-01-01T00:00:00Z"}}"#,
        tid.to_hex()
    ))?)?;
    assert_eq!(sc.version_ns, FUTURE);
    Ok(sc)
}

fn check_scores(db: &TrajectDb, tid: TraceId, count: i64) -> Result<()> {
    let sql = format!("SELECT count() FROM scores WHERE trace_id = '{}'", tid.to_hex());
    assert_eq!(db.query(&sql)?.rows[0][0].as_i64(), Some(count));
    Ok(())
}

#[test]
fn purge_trace_removes_future_overlays_live_on_follower_and_on_replay() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    let tid = TraceId::new_random();
    put_overlays(&db, tid)?;
    db.put_score(score(tid)?)?;
    check_scores(&db, tid, 1)?;
    check_overlays(&db, 1)?;
    let follower_dir = TestDir::new();
    let follower = follower_dir.open()?;
    follower.apply_replicated_wal_entries(db.wal_entries_since(0, 100)?)?;
    check_scores(&follower, tid, 1)?;
    check_overlays(&follower, 1)?;
    let before_purge = db.wal_last_lsn();
    let deleted = db.query(&format!("PURGE TRACE '{}'", tid.to_hex()))?;
    assert_eq!(deleted.rows[0][3].as_i64(), Some(7));
    check_scores(&db, tid, 0)?;
    check_overlays(&db, 0)?;
    follower.apply_replicated_wal_entries(db.wal_entries_since(before_purge, 100)?)?;
    check_scores(&follower, tid, 0)?;
    check_overlays(&follower, 0)?;
    drop(db);
    let db = dir.open()?;
    check_scores(&db, tid, 0)?;
    check_overlays(&db, 0)?;
    db.query("VACUUM")?;
    check_scores(&db, tid, 0)?;
    check_overlays(&db, 0)?;
    drop(db);
    let db = dir.open()?;
    check_scores(&db, tid, 0)?;
    check_overlays(&db, 0)
}

#[test]
fn replay_removes_clock_stamped_tracks_and_chunks() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    let row = json::parse(&format!(
        r#"{{"trace_id":"{}","user_id":"u1","track_id":"clock-track","start_ns":1,
             "chunks":[{{"timestamp_ns":1,"chunk_index":0}}]}}"#,
        TraceId::new_random().to_hex()
    ))?;
    db.create_media_track(MediaTrack::from_json(&row)?)?;
    assert_eq!(db.get_media_track("clock-track")?.chunks.len(), 1);
    assert_eq!(db.query("DELETE USER 'u1'")?.rows[0][3].as_i64(), Some(1));
    let follower_dir = TestDir::new();
    let follower = follower_dir.open()?;
    follower.apply_replicated_wal_entries(db.wal_entries_since(0, 100)?)?;
    drop(db);
    for replica in [follower, dir.open()?] {
        assert!(replica.list_media_tracks()?.is_empty());
        assert!(!replica.export_keyed_tables_json()?.unwrap_or_default().contains("clock-track"));
    }
    // A later event-stamped write under the same key must not be mistaken for
    // a clock-stamped replay of the original put when its SST is already visible.
    let db = dir.open()?;
    let mut later = MediaTrack::from_json(&row)?;
    later.start_ns = FUTURE;
    later.chunks[0].timestamp_ns = FUTURE;
    db.create_media_track(later)?;
    db.compact_eval_lsm()?;
    drop(db);
    let track = dir.open()?.get_media_track("clock-track")?;
    assert_eq!(track.start_ns, FUTURE);
    assert_eq!(track.chunks.len(), 1);
    assert_eq!(track.chunks[0].timestamp_ns, FUTURE);
    Ok(())
}

fn v2_payload(floor: u64, target: &str) -> Vec<u8> {
    let mut payload = b"V2\0".to_vec();
    payload.extend_from_slice(&floor.to_le_bytes());
    payload.extend_from_slice(target.as_bytes());
    payload
}

#[test]
fn legacy_user_purge_derives_winners_on_follower_and_restart() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    put_overlays(&db, TraceId::new_random())?;
    check_overlays(&db, 1)?;
    db.apply_replicated_wal_entries(vec![WalEntry {
        lsn: db.wal_last_lsn() + 1,
        record_type: WalRecordType::GdprPurgeUser,
        payload: v2_payload(1, "u1"),
    }])?;
    check_overlays(&db, 0)?;
    drop(db);
    let db = dir.open()?;
    check_overlays(&db, 0)?;
    db.put_memory(memory("new-consent", "u1")?)?;
    db.put_memory(memory("unrelated", "u2")?)?;
    db.compact_eval_lsm()?;
    drop(db);
    check_memories(&dir.open()?, 1)
}

#[test]
fn original_v2_wal_does_not_erase_post_purge_sst_writes() -> Result<()> {
    for by_trace in [false, true] {
        let dir = TestDir::new();
        let db = dir.open()?;
        let tid = TraceId::new_random();
        let mut old = memory("old", "u1")?;
        old.recorded_ns = 5;
        old.source_trace_id = Some(tid);
        db.put_memory(old)?;
        db.put_memory(memory("unrelated", "u2")?)?;
        drop(db);
        // Append the old format directly, circumvention follower conversion to V3.
        let (mut wal, _, _) = WriteAheadLog::open(dir.0.join("wal"), 1 << 20, SyncMode::Always)?;
        if by_trace {
            wal.append(WalRecordType::GdprPurgeTrace, &v2_payload(10, &tid.to_hex()))?;
        } else {
            wal.append(WalRecordType::GdprPurgeUser, &v2_payload(10, "u1"))?;
        }
        drop(wal);
        let db = dir.open()?;
        check_memories(&db, 0)?;
        let mut later = memory("new-consent", "u1")?;
        later.source_trace_id = Some(tid);
        db.put_memory(later)?;
        db.compact_eval_lsm()?;
        drop(db);
        check_memories(&dir.open()?, 1)?;
    }
    Ok(())
}

#[test]
fn detached_remote_ssts_allow_legacy_recovery_but_block_new_erasure_plans() -> Result<()> {
    let dir = TestDir::new();
    drop(dir.open()?);
    let (mut wal, _, _) = WriteAheadLog::open(dir.0.join("wal"), 1 << 20, SyncMode::Always)?;
    let tid = TraceId::new_random();
    wal.append(WalRecordType::GdprPurgeUser, b"legacy")?;
    wal.append(WalRecordType::GdprPurgeTrace, &v2_payload(10, &tid.to_hex()))?;
    wal.append(WalRecordType::GdprPurgeUser, &[0xff])?;
    drop(wal);
    std::fs::write(
        dir.0.join("eval_lsm/LSM_MANIFEST"),
        "next_id=2\nremote_sst=1|0|remote.tsst|eval/remote.tsst|1024\n",
    )?;
    let db = dir.open()?;
    let before = db.wal_last_lsn();
    assert!(db.delete_user_data("u1").is_err());
    assert!(db.purge_trace(&tid).is_err());
    assert!(db.purge_trace_scores_batch(&[tid]).is_err());
    let key = score(tid)?.lsm_key();
    assert!(db.delete_score(&key).is_err());
    assert!(db.apply_replicated_wal_entries(vec![WalEntry {
        lsn: before + 1,
        record_type: WalRecordType::GdprPurgeUser,
        payload: v2_payload(10, "u1"),
    }]).is_err());
    assert_eq!(db.wal_last_lsn(), before);
    // Versioned LWW deletes do not need to discover an existing winner.
    db.delete_score_at_version(&key, 10)?;
    Ok(())
}

#[test]
fn incomplete_v3_purge_is_not_acknowledged_or_partially_applied() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    db.put_memory(memory("m-now", "u1")?)?;
    let before = db.wal_last_lsn();
    // A valid target followed by a key shorter than its declared length.
    let payload = b"V3\0\x01\x02u1\x00\x077:".to_vec();
    let entry = WalEntry {
        lsn: before + 1,
        record_type: WalRecordType::GdprPurgeUser,
        payload: payload.clone(),
    };
    assert!(db.apply_replicated_wal_entries(vec![entry]).is_err());
    assert_eq!(db.wal_last_lsn(), before);
    assert_eq!(db.recall_memories("tea", Some("u1"), None, 10)?.len(), 1);
    drop(db);
    let (mut wal, _, _) = WriteAheadLog::open(dir.0.join("wal"), 1 << 20, SyncMode::Always)?;
    wal.append(WalRecordType::GdprPurgeUser, &payload)?;
    drop(wal);
    assert!(dir.open().is_err());
    Ok(())
}

#[test]
fn explicit_score_delete_is_ordered_but_unversioned_delete_erases() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    let tid = TraceId::new_random();
    let sc = score(tid)?;
    let key = sc.lsm_key();
    db.put_score(sc)?;
    db.query("VACUUM")?;
    db.delete_score_at_version(&key, FUTURE - 1)?;
    check_scores(&db, tid, 1)?;
    db.delete_score(&key)?;
    check_scores(&db, tid, 0)?;
    drop(db);
    check_scores(&dir.open()?, tid, 0)
}

#[test]
fn score_prune_persists_individual_versions_including_maximum() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    let tid = TraceId::new_random();
    let other = TraceId::new_random();
    let mut max_score = score(tid)?;
    max_score.score_id = "maximum".into();
    max_score.version_ns = u64::MAX;
    db.put_scores(vec![score(tid)?, max_score, score(other)?])?;
    db.query("VACUUM")?;
    check_scores(&db, tid, 2)?;
    assert_eq!(db.purge_trace_scores_batch(&[tid, tid])?, 2);
    check_scores(&db, tid, 0)?;
    check_scores(&db, other, 1)?;
    drop(db);
    let db = dir.open()?;
    check_scores(&db, tid, 0)?;
    db.query("VACUUM")?;
    check_scores(&db, tid, 0)?;
    drop(db);
    let db = dir.open()?;
    check_scores(&db, tid, 0)?;
    check_scores(&db, other, 1)
}
