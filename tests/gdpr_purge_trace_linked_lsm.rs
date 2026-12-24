use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::memory::MemoryRecord;
use trajectdb::model::eval::{
    DatasetItem, DatasetSnapshot, EvalScore, Experiment, ReplayCheckpoint, ScoreSource,
};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::Span;
use trajectdb::multimodal::MediaTrack;
use trajectdb::robotics::{PlanGraph, PlanStep, SensorFrame};
use trajectdb::storage::eval_lsm::EvalLsmStore;
use trajectdb::storage::object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::StatelessS3Config;
use trajectdb::storage::wal::{SyncMode, WalEntry, WalRecordType, WriteAheadLog};

const FUTURE: u64 = 4_102_444_800_000_000_000;

struct TestDir {
    root: PathBuf,
    data: PathBuf,
}

impl TestDir {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "gdpr_trace_lsm_{tag}_{}",
            TraceId::new_random().to_hex()
        ));
        let data = root.join("db");
        fs::create_dir_all(&data).expect("create test dir");
        Self { root, data }
    }

    fn open(&self) -> Result<TrajectDb> {
        let mut cfg = DbConfig::new(&self.data);
        cfg.copy_allowed_dir = Some(self.root.clone());
        TrajectDb::open(cfg)
    }

    fn open_path(path: &Path, allowed_root: &Path) -> Result<TrajectDb> {
        let mut cfg = DbConfig::new(path);
        cfg.copy_allowed_dir = Some(allowed_root.to_path_buf());
        TrajectDb::open(cfg)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn make_span(trace_id: TraceId, span_id: SpanId, user_id: &str, name: &str) -> Span {
    Span {
        trace_id,
        span_id,
        user_id: user_id.into(),
        name: name.into(),
        ..Span::default()
    }
}

fn make_plan(plan_id: &str, trace_id: TraceId, goal: &str, created_ns: u64) -> PlanGraph {
    PlanGraph {
        plan_id: plan_id.into(),
        trace_id,
        agent_name: "planner".into(),
        version: 1,
        goal: goal.into(),
        steps: vec![PlanStep {
            node_id: "step-1".into(),
            parent_id: None,
            description: goal.into(),
            status: "DONE".into(),
            predicted_outcome: "ok".into(),
            actual_outcome: "ok".into(),
            prediction_error: 0.0,
        }],
        created_ns,
    }
}

fn make_dataset_item(
    item_id: &str,
    input_marker: &str,
    source_trace_id: Option<TraceId>,
    source_span_id: Option<SpanId>,
) -> DatasetItem {
    DatasetItem {
        item_id: item_id.into(),
        input: Some(JsonValue::String(input_marker.into())),
        expected: Some(JsonValue::String(format!("{input_marker} expected"))),
        source_trace_id,
        source_span_id,
        metadata: BTreeMap::new(),
        tags: vec!["gdpr_eval".into()],
    }
}

fn make_experiment(
    experiment_id: &str,
    trace_id: Option<TraceId>,
    created_ns: u64,
) -> Experiment {
    let mut config = BTreeMap::new();
    if let Some(tid) = trace_id {
        config.insert("trace_id".into(), JsonValue::String(tid.to_hex()));
    }
    Experiment {
        experiment_id: experiment_id.into(),
        name: experiment_id.into(),
        dataset_name: "shared_ds".into(),
        dataset_version: 1,
        agent_name: "eval-agent".into(),
        agent_version: "1.0".into(),
        model: "gpt-test".into(),
        prompt_hash: "sha-test".into(),
        config,
        created_ns,
    }
}

fn make_sensor_frame(
    frame_id: &str,
    episode_id: &str,
    trace_id: TraceId,
    task_instruction: &str,
    timestamp_ns: u64,
) -> Result<SensorFrame> {
    SensorFrame::from_json(&json::parse(&format!(
        r#"{{"frame_id":"{frame_id}","embodiment_id":"arm-1","episode_id":"{episode_id}",
            "trace_id":"{}","step_index":0,"timestamp_ns":{timestamp_ns},
            "task_instruction":"{task_instruction}"}}"#,
        trace_id.to_hex()
    ))?)
}

fn make_rl_signal(
    signal_id: &str,
    trace_id: TraceId,
    span_id: Option<SpanId>,
    verifier: &str,
    created_ns: u64,
) -> RlSignal {
    RlSignal {
        signal_id: signal_id.into(),
        trace_id,
        span_id,
        verifier: verifier.into(),
        outcome_reward: Some(1.0),
        created_ns,
        ..RlSignal::default()
    }
}

fn make_media_track(track_id: &str, user_id: &str, trace_id: TraceId, start_ns: u64) -> Result<MediaTrack> {
    MediaTrack::from_json(&json::parse(&format!(
        r#"{{"track_id":"{track_id}","user_id":"{user_id}","trace_id":"{}",
            "start_ns":{start_ns},
            "chunks":[{{"timestamp_ns":{start_ns},"chunk_index":0}}]}}"#,
        trace_id.to_hex()
    ))?)
}

fn v2_payload(floor: u64, target: &str) -> Vec<u8> {
    let mut payload = b"V2\0".to_vec();
    payload.extend_from_slice(&floor.to_le_bytes());
    payload.extend_from_slice(target.as_bytes());
    payload
}

fn sst_dir_has_tsst(data_dir: &Path) -> bool {
    let eval_dir = data_dir.join("eval_lsm");
    fs::read_dir(&eval_dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tsst"))
}

fn sst_bytes_contain(data_dir: &Path, needle: &[u8]) -> Result<bool> {
    let eval_dir = data_dir.join("eval_lsm");
    if !eval_dir.exists() {
        return Ok(false);
    }
    for entry in fs::read_dir(&eval_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("tsst") {
            let bytes = fs::read(&path)?;
            if bytes.windows(needle.len()).any(|w| w == needle) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn seed_alice_and_bob_records(
    db: &TrajectDb,
    alice_tid: TraceId,
    bob_tid: TraceId,
    created_ns: u64,
) -> Result<()> {
    db.ingest_span(make_span(alice_tid, SpanId::new_random(), "alice", "alice-op"))?;
    db.ingest_span(make_span(bob_tid, SpanId::new_random(), "bob", "bob-op"))?;

    db.put_plan(make_plan("plan-alice", alice_tid, "ALICE_PLAN_SECRET", created_ns))?;
    db.put_plan(make_plan("plan-bob", bob_tid, "BOB_PLAN_CONTROL", created_ns))?;

    // Shared multi-user DatasetSnapshot containing Alice, Bob, and an unattributed item.
    db.put_dataset(DatasetSnapshot {
        name: "shared_ds".into(),
        version: 1,
        parent_version: None,
        description: "shared multi-user eval set".into(),
        created_ns,
        items: vec![
            make_dataset_item("item-alice-shared", "ALICE_SHARED_INPUT_SECRET", Some(alice_tid), None),
            make_dataset_item("item-bob-shared", "BOB_SHARED_INPUT_CONTROL", Some(bob_tid), None),
            make_dataset_item("item-unattributed", "UNATTRIBUTED_BASELINE_INPUT", None, None),
        ],
    })?;

    // Standalone Alice-only DatasetSnapshot.
    db.put_dataset(DatasetSnapshot {
        name: "alice_only_ds".into(),
        version: 1,
        parent_version: None,
        description: "alice standalone set".into(),
        created_ns,
        items: vec![make_dataset_item(
            "item-alice-solo",
            "ALICE_SOLO_INPUT_SECRET",
            Some(alice_tid),
            None,
        )],
    })?;

    // Trace-linked Experiments (Alice + Bob) and one unlinked shared Experiment.
    db.put_experiment(make_experiment("exp-alice-linked", Some(alice_tid), created_ns))?;
    db.put_experiment(make_experiment("exp-bob-linked", Some(bob_tid), created_ns))?;
    db.put_experiment(make_experiment("exp-shared-unlinked", None, created_ns))?;

    // Robotics SensorFrames + LeRobot episodes.
    db.put_sensor_frame(make_sensor_frame(
        "frame-alice",
        "ep-alice",
        alice_tid,
        "ALICE_TASK_SECRET",
        created_ns,
    )?)?;
    db.put_sensor_frame(make_sensor_frame(
        "frame-bob",
        "ep-bob",
        bob_tid,
        "BOB_TASK_CONTROL",
        created_ns,
    )?)?;

    // RL signals.
    db.put_rl_signal(make_rl_signal(
        "sig-alice",
        alice_tid,
        None,
        "ALICE_VERIFIER_SECRET",
        created_ns,
    ))?;
    db.put_rl_signal(make_rl_signal(
        "sig-bob",
        bob_tid,
        None,
        "BOB_VERIFIER_CONTROL",
        created_ns,
    ))?;

    Ok(())
}

fn seed_alice_and_bob_sst_state(
    db: &TrajectDb,
    alice_tid: TraceId,
    bob_tid: TraceId,
    created_ns: u64,
) -> Result<()> {
    seed_alice_and_bob_records(db, alice_tid, bob_tid, created_ns)?;
    // Flush everything to SSTs on disk BEFORE any GDPR erasure runs.
    db.flush()?;
    db.compact_eval_lsm()?;
    Ok(())
}

fn assert_alice_gone_and_bob_intact(
    db: &TrajectDb,
    alice_tid: TraceId,
    bob_tid: TraceId,
) -> Result<()> {
    // Spans
    assert!(db.get_trace_spans(&alice_tid)?.is_empty(), "alice trace spans must be erased");
    assert_eq!(db.get_trace_spans(&bob_tid)?.len(), 1, "bob trace spans must stay");

    // Plans
    let plans = db.query("SELECT plan_id, trace_id, goal FROM plans")?;
    assert_eq!(plans.rows.len(), 1, "only bob plan should remain: {:?}", plans.rows);
    assert_eq!(plans.rows[0][0].as_str(), Some("plan-bob"));
    assert_eq!(plans.rows[0][1].as_str(), Some(bob_tid.to_hex().as_str()));
    assert_eq!(plans.rows[0][2].as_str(), Some("BOB_PLAN_CONTROL"));

    // Shared DatasetSnapshot: Bob's item + unattributed item MUST remain intact; Alice's item GONE.
    let shared_rows = db.query("SELECT item_id, source_trace_id, input FROM dataset('shared_ds')")?;
    let shared_ids: Vec<&str> = shared_rows
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    assert_eq!(
        shared_ids,
        vec!["item-bob-shared", "item-unattributed"],
        "shared dataset must keep Bob and unattributed items while dropping Alice"
    );
    let shared_snap = db
        .get_dataset("shared_ds", Some(1))?
        .expect("shared_ds v1 must still exist for Bob");
    assert_eq!(shared_snap.items.len(), 2);
    assert!(shared_snap.items.iter().all(|i| i.source_trace_id != Some(alice_tid)));

    // Standalone Alice-only DatasetSnapshot: 0 items left, no Alice payload queryable.
    let solo_rows = db.query("SELECT item_id, source_trace_id, input FROM dataset('alice_only_ds')")?;
    assert!(solo_rows.rows.is_empty(), "alice_only_ds must have zero remaining items");

    // Experiments: Alice's trace-linked experiment gone; Bob's + unlinked shared intact.
    let exps = db.query("SELECT experiment_id FROM experiments")?;
    let mut exp_ids: Vec<&str> = exps.rows.iter().filter_map(|r| r[0].as_str()).collect();
    exp_ids.sort_unstable();
    assert_eq!(exp_ids, vec!["exp-bob-linked", "exp-shared-unlinked"]);

    // SensorFrames + LeRobot episode export (both Rust API and SQL).
    let frames = db.query("SELECT frame_id, trace_id, episode_id FROM sensor_frames")?;
    assert_eq!(frames.rows.len(), 1, "only bob sensor frame should remain");
    assert_eq!(frames.rows[0][0].as_str(), Some("frame-bob"));
    assert_eq!(frames.rows[0][1].as_str(), Some(bob_tid.to_hex().as_str()));

    assert!(
        db.export_lerobot_episode("ep-alice").is_err(),
        "erased alice LeRobot episode must not be exportable"
    );
    assert!(
        db.query("EXPORT LEROBOT 'ep-alice'").is_err(),
        "SQL EXPORT LEROBOT must not expose erased alice episode"
    );
    let bob_ep = db.export_lerobot_episode("ep-bob")?;
    assert_eq!(bob_ep.get("task").and_then(JsonValue::as_str), Some("BOB_TASK_CONTROL"));

    // RL signals
    let sigs = db.query("SELECT signal_id, trace_id, verifier FROM rl_signals")?;
    assert_eq!(sigs.rows.len(), 1, "only bob rl_signal should remain");
    assert_eq!(sigs.rows[0][0].as_str(), Some("sig-bob"));
    assert_eq!(sigs.rows[0][1].as_str(), Some(bob_tid.to_hex().as_str()));
    assert_eq!(sigs.rows[0][2].as_str(), Some("BOB_VERIFIER_CONTROL"));

    Ok(())
}

#[test]
fn delete_user_erases_sst_plans_shared_dataset_items_experiments_sensor_frames_rl_signals_and_backup()
-> Result<()> {
    let dir = TestDir::new("delete_user_all_lsm");
    let alice_tid = TraceId::parse_flexible("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")?;
    let bob_tid = TraceId::parse_flexible("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")?;

    let db = dir.open()?;
    seed_alice_and_bob_sst_state(&db, alice_tid, bob_tid, 1_700_000_000_000_000_000)?;
    assert!(sst_dir_has_tsst(&dir.data), "fixture must flush rows into SSTables");

    // Positive controls before erasure.
    assert_eq!(db.query("SELECT plan_id FROM plans")?.rows.len(), 2);
    assert_eq!(db.query("SELECT item_id FROM dataset('shared_ds')")?.rows.len(), 3);
    assert_eq!(db.query("SELECT frame_id FROM sensor_frames")?.rows.len(), 2);
    assert_eq!(db.query("SELECT signal_id FROM rl_signals")?.rows.len(), 2);
    let alice_ep = db.export_lerobot_episode("ep-alice")?;
    assert_eq!(alice_ep.get("task").and_then(JsonValue::as_str), Some("ALICE_TASK_SECRET"));

    // Run DELETE USER 'alice': 1 plan + 2 dataset items + 1 experiment + 1 sensor frame + 1 rl signal = 6 LSM records.
    let res = db.query("DELETE USER 'alice'")?;
    assert_eq!(res.rows[0][1].as_i64(), Some(1), "spans_purged");
    assert_eq!(res.rows[0][3].as_i64(), Some(6), "lsm_records_purged");
    assert_alice_gone_and_bob_intact(&db, alice_tid, bob_tid)?;

    // Repeating DELETE USER without intervening writes reports 0 purged.
    let repeat = db.query("DELETE USER 'alice'")?;
    assert_eq!(repeat.rows[0][3].as_i64(), Some(0));

    // VACUUM + reopen from disk.
    db.query("VACUUM")?;
    assert_alice_gone_and_bob_intact(&db, alice_tid, bob_tid)?;
    drop(db);

    let db = dir.open()?;
    assert_alice_gone_and_bob_intact(&db, alice_tid, bob_tid)?;

    // Backup taken after erasure + restore + verify restored DB and raw SST bytes.
    let backup_dir = dir.root.join("backup");
    let restore_dir = dir.root.join("restored");
    db.backup_to(&backup_dir)?;
    drop(db);

    TrajectDb::restore_from_backup(&backup_dir, &restore_dir)?;
    for secret in [
        b"ALICE_PLAN_SECRET".as_slice(),
        b"ALICE_SHARED_INPUT_SECRET".as_slice(),
        b"ALICE_SOLO_INPUT_SECRET".as_slice(),
        b"ALICE_TASK_SECRET".as_slice(),
        b"ALICE_VERIFIER_SECRET".as_slice(),
    ] {
        assert!(
            !sst_bytes_contain(&restore_dir, secret)?,
            "restored SSTables must not retain erased Alice marker {:?}",
            std::str::from_utf8(secret)
        );
    }
    let restored = TestDir::open_path(&restore_dir, &dir.root)?;
    assert_alice_gone_and_bob_intact(&restored, alice_tid, bob_tid)
}

#[test]
fn purge_trace_erases_future_sst_plans_shared_dataset_items_experiments_sensor_frames_rl_signals_and_backup()
-> Result<()> {
    let dir = TestDir::new("purge_trace_all_lsm");
    let alice_tid = TraceId::parse_flexible("55555555555555555555555555555555")?;
    let bob_tid = TraceId::parse_flexible("66666666666666666666666666666666")?;

    let db = dir.open()?;
    // Seed with future-dated timestamps (year 2100) flushed to SSTs to ensure successor versioning wins.
    seed_alice_and_bob_sst_state(&db, alice_tid, bob_tid, FUTURE)?;
    assert!(sst_dir_has_tsst(&dir.data), "fixture must flush rows into SSTables");

    let res = db.query(&format!("PURGE TRACE '{}'", alice_tid.to_hex()))?;
    assert_eq!(res.rows[0][1].as_i64(), Some(1), "spans_purged");
    assert_eq!(res.rows[0][3].as_i64(), Some(6), "lsm_records_purged");
    assert_alice_gone_and_bob_intact(&db, alice_tid, bob_tid)?;

    // Crash-like reopen BEFORE VACUUM (WAL replay of single-frame V3 + DatasetSnapshot).
    drop(db);
    let db = dir.open()?;
    assert_alice_gone_and_bob_intact(&db, alice_tid, bob_tid)?;

    // VACUUM + reopen + backup + restore.
    db.query("VACUUM")?;
    drop(db);
    let db = dir.open()?;
    assert_alice_gone_and_bob_intact(&db, alice_tid, bob_tid)?;

    let backup_dir = dir.root.join("backup");
    let restore_dir = dir.root.join("restored");
    db.backup_to(&backup_dir)?;
    drop(db);

    TrajectDb::restore_from_backup(&backup_dir, &restore_dir)?;
    let restored = TestDir::open_path(&restore_dir, &dir.root)?;
    assert_alice_gone_and_bob_intact(&restored, alice_tid, bob_tid)
}

#[test]
fn empty_user_and_zero_trace_targets_refused_and_unattributed_dataset_items_preserved() -> Result<()>
{
    let dir = TestDir::new("empty_target_guard");
    let db = dir.open()?;
    let alice_tid = TraceId::new_random();

    db.ingest_span(make_span(alice_tid, SpanId::new_random(), "alice", "op"))?;
    db.put_dataset(DatasetSnapshot {
        name: "unattributed_ds".into(),
        version: 1,
        parent_version: None,
        description: "contains unattributed and zero-trace items".into(),
        created_ns: 1_700_000_000_000_000_000,
        items: vec![
            make_dataset_item("item-no-trace", "KEEP_NO_TRACE", None, None),
            make_dataset_item("item-zero-trace", "KEEP_ZERO_TRACE", Some(TraceId::ZERO), None),
            make_dataset_item("item-alice", "ERASE_ALICE", Some(alice_tid), None),
        ],
    })?;
    db.flush()?;
    db.compact_eval_lsm()?;

    // DELETE USER '' must fail cleanly with InvalidArgument via both SQL and Rust API.
    let sql_err = db
        .query("DELETE USER ''")
        .expect_err("DELETE USER '' must be refused");
    assert!(
        matches!(sql_err, DbError::InvalidArgument(_)),
        "expected InvalidArgument for DELETE USER '', got {sql_err:?}"
    );
    let api_err = db
        .delete_user_data("")
        .expect_err("delete_user_data(\"\") must be refused");
    assert!(
        matches!(api_err, DbError::InvalidArgument(_)),
        "expected InvalidArgument for delete_user_data(\"\"), got {api_err:?}"
    );

    // PURGE TRACE with zero trace_id must also fail cleanly with InvalidArgument.
    let zero_sql_err = db
        .query("PURGE TRACE '00000000000000000000000000000000'")
        .expect_err("PURGE TRACE zero must be refused");
    assert!(
        matches!(zero_sql_err, DbError::InvalidArgument(_)),
        "expected InvalidArgument for zero trace purge, got {zero_sql_err:?}"
    );
    let zero_api_err = db
        .purge_trace(&TraceId::ZERO)
        .expect_err("purge_trace(ZERO) must be refused");
    assert!(
        matches!(zero_api_err, DbError::InvalidArgument(_)),
        "expected InvalidArgument for purge_trace(ZERO), got {zero_api_err:?}"
    );

    // All three dataset items must still exist after rejected purges.
    assert_eq!(
        db.query("SELECT item_id FROM dataset('unattributed_ds')")?.rows.len(),
        3
    );

    // Valid DELETE USER 'alice' erases ONLY item-alice (matched by real source_trace_id).
    let res = db.query("DELETE USER 'alice'")?;
    assert_eq!(res.rows[0][3].as_i64(), Some(1));
    db.query("VACUUM")?;
    drop(db);

    let db = dir.open()?;
    let rows = db.query("SELECT item_id FROM dataset('unattributed_ds')")?;
    let ids: Vec<&str> = rows.rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert_eq!(ids, vec!["item-no-trace", "item-zero-trace"]);
    Ok(())
}

#[test]
fn mixed_user_trace_preserves_other_user_span_dataset_items_and_rl_signals() -> Result<()> {
    let dir = TestDir::new("mixed_trace_span_isolation");
    let shared_tid = TraceId::new_random();
    let alice_sid = SpanId::new_random();
    let bob_sid = SpanId::new_random();

    let db = dir.open()?;
    db.ingest_span(make_span(shared_tid, alice_sid, "alice", "alice-step"))?;
    db.ingest_span(make_span(shared_tid, bob_sid, "bob", "bob-step"))?;

    db.put_dataset(DatasetSnapshot {
        name: "mixed_trace_ds".into(),
        version: 1,
        parent_version: None,
        description: "span-attributed items on one shared trace".into(),
        created_ns: 1_700_000_000_000_000_000,
        items: vec![
            make_dataset_item("item-alice-span", "ALICE_SPAN_ITEM", Some(shared_tid), Some(alice_sid)),
            make_dataset_item("item-bob-span", "BOB_SPAN_ITEM", Some(shared_tid), Some(bob_sid)),
        ],
    })?;
    db.put_rl_signal(make_rl_signal(
        "sig-alice-span",
        shared_tid,
        Some(alice_sid),
        "alice-verifier",
        1_700_000_000_000_000_000,
    ))?;
    db.put_rl_signal(make_rl_signal(
        "sig-bob-span",
        shared_tid,
        Some(bob_sid),
        "bob-verifier",
        1_700_000_000_000_000_000,
    ))?;
    db.flush()?;
    db.compact_eval_lsm()?;

    let res = db.query("DELETE USER 'alice'")?;
    assert_eq!(res.rows[0][1].as_i64(), Some(1), "only alice span removed");
    assert_eq!(res.rows[0][3].as_i64(), Some(2), "alice dataset item + alice rl signal");

    db.query("VACUUM")?;
    drop(db);

    let db = dir.open()?;
    let surviving_spans = db.get_trace_spans(&shared_tid)?;
    assert_eq!(surviving_spans.len(), 1);
    assert_eq!(surviving_spans[0].span_id, bob_sid);

    let ds_rows = db.query("SELECT item_id FROM dataset('mixed_trace_ds')")?;
    assert_eq!(ds_rows.rows.len(), 1);
    assert_eq!(ds_rows.rows[0][0].as_str(), Some("item-bob-span"));

    let rl_rows = db.query("SELECT signal_id FROM rl_signals")?;
    assert_eq!(rl_rows.rows.len(), 1);
    assert_eq!(rl_rows.rows[0][0].as_str(), Some("sig-bob-span"));
    Ok(())
}

#[test]
fn replay_old_v1_v2_wal_erases_pre_purge_high_version_legacy_rows_while_keeping_post_purge_writes()
-> Result<()> {
    // Part A: Legacy V2 (v1.12.0) purge with SST-resident pre-purge high-version MediaTrack +
    // MemoryRecord (versions above purge floor) AND post-purge writes after the purge LSN.
    // Legacy V2 purges erase legacy namespaces only (matching v1.12.0 leader semantics).
    let dir = TestDir::new("legacy_v2_media_position");
    let alice_tid = TraceId::new_random();
    let bob_tid = TraceId::new_random();
    let last_lsn = {
        let db = dir.open()?;
        db.ingest_span(make_span(alice_tid, SpanId::new_random(), "alice", "alice-op"))?;
        db.ingest_span(make_span(bob_tid, SpanId::new_random(), "bob", "bob-op"))?;
        // Pre-purge MediaTracks and Memories stored at FUTURE (far above the V2 floor of 10).
        db.create_media_track(make_media_track("old-future-track", "alice", alice_tid, FUTURE)?)?;
        db.create_media_track(make_media_track("bob-control-track", "bob", bob_tid, FUTURE)?)?;
        let mut alice_mem = MemoryRecord::from_json(&json::parse(
            r#"{"memory_id":"m-alice-pre","user_id":"alice","content":"ALICE_PRE_SECRET"}"#,
        )?)?;
        alice_mem.recorded_ns = FUTURE;
        db.put_memory(alice_mem)?;
        let mut bob_mem = MemoryRecord::from_json(&json::parse(
            r#"{"memory_id":"m-bob-control","user_id":"bob","content":"BOB_CONTROL"}"#,
        )?)?;
        bob_mem.recorded_ns = FUTURE;
        db.put_memory(bob_mem)?;
        // Non-legacy PlanGraph on Alice's trace: legacy V2 replay must match v1.12.0 semantics.
        db.put_plan(make_plan("plan-alice-v2", alice_tid, "LEGACY_V2_PLAN", FUTURE))?;
        db.flush()?;
        db.compact_eval_lsm()?;
        db.wal_last_lsn()
    };

    // Append an old-format V2 (v1.12.0) GdprPurgeUser record with floor=10 (< FUTURE) directly to WAL.
    {
        let (mut wal, _, _) = WriteAheadLog::open(dir.data.join("wal"), 1 << 20, SyncMode::Always)?;
        wal.fast_forward_lsn(last_lsn);
        wal.append(WalRecordType::GdprPurgeUser, &v2_payload(10, "alice"))?;
        drop(wal);
    }

    // Reopen: replay compares write position (LSN), NOT version vs floor, so pre-purge
    // high-version legacy MediaTrack + MemoryRecord MUST be erased while Bob stays intact!
    {
        let db = dir.open()?;
        assert!(db.get_trace_spans(&alice_tid)?.is_empty());
        assert_eq!(db.get_trace_spans(&bob_tid)?.len(), 1);
        assert!(
            db.get_media_track("old-future-track").is_err(),
            "pre-purge high-version media track must be erased by old V2 purge replay"
        );
        assert!(
            db.get_media_track("bob-control-track").is_ok(),
            "bob control media track must stay readable"
        );
        assert!(
            db.query("SELECT memory_id FROM memories WHERE user_id = 'alice'")?.rows.is_empty(),
            "pre-purge high-version memory must be erased by old V2 purge replay"
        );
        assert_eq!(
            db.query("SELECT memory_id FROM memories WHERE user_id = 'bob'")?.rows.len(),
            1
        );
        assert_eq!(
            db.query("SELECT plan_id FROM plans")?.rows.len(),
            1,
            "legacy V2 replay must preserve v1.12.0 scope (legacy namespaces only)"
        );

        // Write NEW records for alice AFTER the V2 purge and flush to SST WITHOUT pruning WAL.
        db.create_media_track(make_media_track("post-purge-track", "alice", TraceId::new_random(), FUTURE)?)?;
        db.create_media_track(make_media_track("post-purge-clock-track", "alice", TraceId::new_random(), 2)?)?;
        let mut post_mem = MemoryRecord::from_json(&json::parse(
            r#"{"memory_id":"m-alice-post","user_id":"alice","content":"POST_PURGE_OK"}"#,
        )?)?;
        post_mem.recorded_ns = 20;
        db.put_memory(post_mem)?;
        db.compact_eval_lsm()?;
        drop(db);
    }

    // Reopen again with old V2 purge STILL in WAL ahead of the post-purge writes:
    // pre-purge high-version rows stay gone while ALL post-purge rows survive!
    {
        let db = dir.open()?;
        assert!(db.get_media_track("old-future-track").is_err());
        assert!(db.get_media_track("bob-control-track").is_ok());
        assert_eq!(db.get_media_track("post-purge-track")?.start_ns, FUTURE);
        assert_eq!(db.get_media_track("post-purge-clock-track")?.start_ns, 2);
        let mems = db.query("SELECT memory_id FROM memories WHERE user_id = 'alice'")?;
        assert_eq!(mems.rows.len(), 1);
        assert_eq!(mems.rows[0][0].as_str(), Some("m-alice-post"));
    }

    // Part B: Legacy V1 (pre-v1.12 raw target) GdprPurgeTrace replay on SST-resident legacy rows.
    let v1_dir = TestDir::new("legacy_v1_trace_replay");
    let t_v1_alice = TraceId::new_random();
    let t_v1_bob = TraceId::new_random();
    let v1_last_lsn = {
        let db = v1_dir.open()?;
        db.ingest_span(make_span(t_v1_alice, SpanId::new_random(), "alice", "v1-alice"))?;
        db.ingest_span(make_span(t_v1_bob, SpanId::new_random(), "bob", "v1-bob"))?;
        db.put_score(EvalScore {
            score_id: "sc-v1-alice".into(),
            trace_id: t_v1_alice,
            span_id: None,
            name: "q".into(),
            value_num: Some(1.0),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Human,
            evaluator_version: String::new(),
            rationale: "ok".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: FUTURE,
            version_ns: FUTURE,
        })?;
        db.put_score(EvalScore {
            score_id: "sc-v1-bob".into(),
            trace_id: t_v1_bob,
            span_id: None,
            name: "q".into(),
            value_num: Some(1.0),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Human,
            evaluator_version: String::new(),
            rationale: "ok".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: FUTURE,
            version_ns: FUTURE,
        })?;
        db.create_media_track(make_media_track("v1-alice-track", "alice", t_v1_alice, FUTURE)?)?;
        db.create_media_track(make_media_track("v1-bob-track", "bob", t_v1_bob, FUTURE)?)?;
        db.put_plan(make_plan("plan-v1-alice", t_v1_alice, "LEGACY_V1_PLAN", FUTURE))?;
        db.flush()?;
        db.compact_eval_lsm()?;
        db.wal_last_lsn()
    };
    {
        let (mut wal, _, _) = WriteAheadLog::open(v1_dir.data.join("wal"), 1 << 20, SyncMode::Always)?;
        wal.fast_forward_lsn(v1_last_lsn);
        wal.append(WalRecordType::GdprPurgeTrace, t_v1_alice.to_hex().as_bytes())?;
        drop(wal);
    }
    {
        let db = v1_dir.open()?;
        assert!(db.get_trace_spans(&t_v1_alice)?.is_empty());
        assert_eq!(db.get_trace_spans(&t_v1_bob)?.len(), 1);
        let scores = db.query("SELECT score_id FROM scores")?;
        assert_eq!(scores.rows.len(), 1);
        assert_eq!(scores.rows[0][0].as_str(), Some("sc-v1-bob"));
        assert!(db.get_media_track("v1-alice-track").is_err());
        assert!(db.get_media_track("v1-bob-track").is_ok());
        assert_eq!(
            db.query("SELECT plan_id FROM plans")?.rows.len(),
            1,
            "legacy V1 trace replay must preserve legacy namespace scope"
        );
    }

    // Part C: Legacy V2 follower replication, legacy V3 WAL payload, and malformed TDB_EVAL_DEL_V1 fail-closed check.
    let v3_dir = TestDir::new("legacy_v3_and_malformed_ext");
    {
        let db = v3_dir.open()?;
        let t_foll = TraceId::new_random();
        db.ingest_span(make_span(t_foll, SpanId::new_random(), "charlie", "c-op"))?;
        db.put_memory(MemoryRecord::from_json(&json::parse(
            r#"{"memory_id":"m-v2-foll","user_id":"charlie","content":"legacy v2 follower"}"#,
        )?)?)?;
        db.put_plan(make_plan("plan-v2-foll", t_foll, "KEEP_ON_LEGACY_V2", 1_700_000_000_000_000_000))?;
        db.put_memory(MemoryRecord::from_json(&json::parse(
            r#"{"memory_id":"m-v3","user_id":"alice","content":"legacy v3 test"}"#,
        )?)?)?;
        db.flush()?;
        db.compact_eval_lsm()?;

        // Legacy V2 leader entry shipped to follower: must erase charlie's span + legacy memory
        // without touching charlie's PlanGraph (matching legacy V2 leader).
        let lsn = db.wal_last_lsn() + 1;
        db.apply_replicated_wal_entries(vec![WalEntry {
            lsn,
            record_type: WalRecordType::GdprPurgeUser,
            payload: v2_payload(FUTURE, "charlie"),
        }])?;
        assert!(db.get_trace_spans(&t_foll)?.is_empty());
        assert!(db.query("SELECT memory_id FROM memories WHERE user_id = 'charlie'")?.rows.is_empty());
        assert_eq!(db.query("SELECT plan_id FROM plans")?.rows.len(), 1);

        // Valid V3 payload deleting 7:m-v3.
        let mut v3 = b"V3\0".to_vec();
        trajectdb::codec::varint::encode_u64(FUTURE, &mut v3);
        trajectdb::codec::varint::encode_u64(5, &mut v3);
        v3.extend_from_slice(b"alice");
        trajectdb::codec::varint::encode_u64(0, &mut v3);
        trajectdb::codec::varint::encode_u64(6, &mut v3);
        v3.extend_from_slice(b"7:m-v3");
        let lsn = db.wal_last_lsn() + 1;
        db.apply_replicated_wal_entries(vec![WalEntry {
            lsn,
            record_type: WalRecordType::GdprPurgeUser,
            payload: v3,
        }])?;
        assert!(db.query("SELECT memory_id FROM memories WHERE user_id = 'alice'")?.rows.is_empty());

        // Malformed extended V3 GDPR payload (truncated key and unknown namespace) must fail
        // closed without advancing WAL.
        let before_bad_v3 = db.wal_last_lsn();
        let mut bad_v3_trunc = b"V3\0".to_vec();
        trajectdb::codec::varint::encode_u64(FUTURE, &mut bad_v3_trunc);
        trajectdb::codec::varint::encode_u64(5, &mut bad_v3_trunc);
        bad_v3_trunc.extend_from_slice(b"alice");
        bad_v3_trunc.extend_from_slice(&[0u8, 10u8, b'9', b':']);
        let err = db
            .apply_replicated_wal_entries(vec![WalEntry {
                lsn: before_bad_v3 + 1,
                record_type: WalRecordType::GdprPurgeUser,
                payload: bad_v3_trunc,
            }])
            .expect_err("truncated extended V3 GDPR payload must be rejected");
        assert!(matches!(err, DbError::Corruption(_)), "expected Corruption, got {err:?}");
        assert_eq!(db.wal_last_lsn(), before_bad_v3);

        let mut bad_v3_ns = b"V3\0".to_vec();
        trajectdb::codec::varint::encode_u64(FUTURE, &mut bad_v3_ns);
        trajectdb::codec::varint::encode_u64(5, &mut bad_v3_ns);
        bad_v3_ns.extend_from_slice(b"alice");
        trajectdb::codec::varint::encode_u64(0, &mut bad_v3_ns);
        trajectdb::codec::varint::encode_u64(6, &mut bad_v3_ns);
        bad_v3_ns.extend_from_slice(b"99:bad");
        let err = db
            .apply_replicated_wal_entries(vec![WalEntry {
                lsn: before_bad_v3 + 1,
                record_type: WalRecordType::GdprPurgeUser,
                payload: bad_v3_ns,
            }])
            .expect_err("unknown namespace in V3 GDPR payload must be rejected");
        assert!(matches!(err, DbError::Corruption(_)), "expected Corruption, got {err:?}");
        assert_eq!(db.wal_last_lsn(), before_bad_v3);

        // Malformed extended Eval delete payload (truncated TDB_EVAL_DEL_V1) must fail closed without advancing WAL.
        let before = db.wal_last_lsn();
        let mut bad_ext = b"TDB_EVAL_DEL_V1\0".to_vec();
        bad_ext.extend_from_slice(&1u64.to_le_bytes());
        bad_ext.extend_from_slice(&[1u8, 0u8, 10u8, b'9', b':']);
        let err = db
            .apply_replicated_wal_entries(vec![WalEntry {
                lsn: before + 1,
                record_type: WalRecordType::RebalancePruneAux,
                payload: bad_ext.clone(),
            }])
            .expect_err("truncated extended Eval delete WAL payload must be rejected");
        assert!(matches!(err, DbError::Corruption(_)), "expected Corruption, got {err:?}");
        assert_eq!(db.wal_last_lsn(), before);
        drop(db);

        // Appending malformed extended Eval delete directly to WAL must also fail closed on startup open.
        let (mut wal, _, _) = WriteAheadLog::open(v3_dir.data.join("wal"), 1 << 20, SyncMode::Always)?;
        wal.fast_forward_lsn(before);
        wal.append(WalRecordType::RebalancePruneAux, &bad_ext)?;
        drop(wal);
        assert!(
            v3_dir.open().is_err(),
            "corrupt extended Eval delete WAL record must fail startup open"
        );
    }

    Ok(())
}

#[test]
fn replicated_follower_applies_v3_backward_compatible_purge_and_shared_dataset_item_rewrites() -> Result<()> {
    let leader_dir = TestDir::new("v3_follower_leader");
    let follower_dir = TestDir::new("v3_follower_replica");
    let alice_tid = TraceId::new_random();
    let bob_tid = TraceId::new_random();

    let leader = leader_dir.open()?;
    let follower = follower_dir.open()?;

    // Seed leader, replicate all seed WAL entries to follower before WAL prune, then flush both to SSTs.
    seed_alice_and_bob_records(&leader, alice_tid, bob_tid, FUTURE)?;
    follower.apply_replicated_wal_entries(leader.wal_entries_since(0, 1000)?)?;
    leader.flush()?;
    leader.compact_eval_lsm()?;
    follower.flush()?;
    follower.compact_eval_lsm()?;
    assert!(sst_dir_has_tsst(&leader_dir.data));
    assert!(sst_dir_has_tsst(&follower_dir.data));

    let before_purge = leader.wal_last_lsn();
    let res = leader.query("DELETE USER 'alice'")?;
    assert_eq!(res.rows[0][3].as_i64(), Some(6));
    assert_alice_gone_and_bob_intact(&leader, alice_tid, bob_tid)?;

    let purge_entries = leader.wal_entries_since(before_purge, 100)?;
    assert_eq!(
        purge_entries.last().map(|e| e.record_type),
        Some(WalRecordType::GdprPurgeUser),
        "GdprPurgeUser must be the final commit frame in the atomic GDPR WAL batch"
    );
    let gdpr_frames: Vec<_> = purge_entries
        .iter()
        .filter(|e| e.record_type == WalRecordType::GdprPurgeUser)
        .collect();
    assert_eq!(
        gdpr_frames.len(),
        1,
        "DELETE USER must emit exactly one self-contained V3 GdprPurgeUser commit frame"
    );
    assert!(
        gdpr_frames[0].payload.starts_with(b"V3\0"),
        "DELETE USER must emit V3 GdprPurgeUser payload carrying both legacy and extended tombstones"
    );
    assert!(
        purge_entries
            .iter()
            .all(|e| (e.record_type as u8) <= 33),
        "GDPR WAL frames must use only record types known to v1.12.0 (<= 33, never RebalancePruneAux=36)"
    );
    assert!(
        purge_entries
            .iter()
            .any(|e| e.record_type == WalRecordType::DatasetSnapshot),
        "per-item dataset rewrites must be logged as standard DatasetSnapshot records"
    );
    follower.apply_replicated_wal_entries(purge_entries)?;
    assert_alice_gone_and_bob_intact(&follower, alice_tid, bob_tid)?;

    follower.query("VACUUM")?;
    drop(follower);
    let reopened = follower_dir.open()?;
    assert_alice_gone_and_bob_intact(&reopened, alice_tid, bob_tid)
}

#[test]
fn crash_replay_never_resurrects_pre_purge_row_when_same_key_written_post_purge_with_older_version()
-> Result<()> {
    // Part A: V2 legacy purge in WAL where the SAME key is written BEFORE the purge at FUTURE
    // and written AGAIN AFTER the purge with an OLDER version (5 < FUTURE). Crash replay must
    // apply the purge at its exact LSN and never resurrect the pre-purge FUTURE row.
    let dir = TestDir::new("crash_replay_no_resurrect_v2");
    {
        let db = dir.open()?;
        let mut pre = MemoryRecord::from_json(&json::parse(
            r#"{"memory_id":"m-same","user_id":"alice","content":"PRE_PURGE_SECRET"}"#,
        )?)?;
        pre.recorded_ns = FUTURE;
        db.put_memory(pre)?;
        let last_lsn = db.wal_last_lsn();
        drop(db);

        let (mut wal, _, _) = WriteAheadLog::open(dir.data.join("wal"), 1 << 20, SyncMode::Always)?;
        wal.fast_forward_lsn(last_lsn);
        wal.append(WalRecordType::GdprPurgeUser, &v2_payload(10, "alice"))?;
        let mut post_older = MemoryRecord::from_json(&json::parse(
            r#"{"memory_id":"m-same","user_id":"alice","content":"POST_OLDER_REJECTED"}"#,
        )?)?;
        post_older.recorded_ns = 5;
        wal.append(WalRecordType::Memory, &post_older.encode_bin())?;
        drop(wal);
    }
    {
        let db = dir.open()?;
        let rows = db.query("SELECT memory_id, content FROM memories WHERE user_id = 'alice'")?;
        assert!(
            rows.rows.is_empty(),
            "pre-purge FUTURE row must never resurrect when same key is written post-purge with older version: {:?}",
            rows.rows
        );
    }

    // Part B: Live V3 DELETE USER followed by post-purge rewrite of the SAME MediaTrack key
    // (lower event timestamp, new content), then crash reopen without flush.
    let media_dir = TestDir::new("crash_replay_no_resurrect_media");
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    {
        let db = media_dir.open()?;
        db.create_media_track(make_media_track("same-track", "alice", tid1, 1)?)?;
        db.query("DELETE USER 'alice'")?;
        db.create_media_track(make_media_track("same-track", "alice", tid2, 2)?)?;
        drop(db);
    }
    {
        let db = media_dir.open()?;
        let track = db.get_media_track("same-track")?;
        assert_eq!(track.trace_id, tid2, "post-purge track must survive without resurrecting pre-purge track");
        assert_eq!(track.start_ns, 2);
    }
    Ok(())
}

#[test]
fn stateless_s3_delete_user_erases_remote_span_linked_records_and_isolates_shared_trace_other_users()
-> Result<()> {
    let dir = TestDir::new("stateless_s3_gdpr");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let cfg = DbConfig::new(&dir.data).with_stateless_s3(store, StatelessS3Config::default());
    let db = TrajectDb::open(cfg)?;

    let alice_tid = TraceId::parse_flexible("11111111111111111111111111111111")?;
    let bob_tid = TraceId::parse_flexible("22222222222222222222222222222222")?;
    let shared_tid = TraceId::parse_flexible("33333333333333333333333333333333")?;
    let alice_shared_sid = SpanId::new_random();
    let bob_shared_sid = SpanId::new_random();
    let ts = 1_700_000_000_000_000_000;

    seed_alice_and_bob_records(&db, alice_tid, bob_tid, ts)?;

    // Seed a SHARED trace containing both Alice's and Bob's remote S3 spans, PLUS an Alice
    // MemoryRecord referencing `shared_tid` (which populates `user_owned_traces`). Subtracting
    // `remote_other_user_traces` / `remote_other_user_spans` MUST prevent Alice's DELETE USER from
    // treating `shared_tid` as exclusive and erasing Bob's trace-level or span-level records!
    db.ingest_span(make_span(shared_tid, alice_shared_sid, "alice", "alice-shared"))?;
    db.ingest_span(make_span(shared_tid, bob_shared_sid, "bob", "bob-shared"))?;
    let mut alice_shared_mem = MemoryRecord::from_json(&json::parse(&format!(
        r#"{{"memory_id":"mem-alice-shared-trace","user_id":"alice","source_trace_id":"{}","content":"alice shared mem"}}"#,
        shared_tid.to_hex()
    ))?)?;
    alice_shared_mem.recorded_ns = ts;
    db.put_memory(alice_shared_mem)?;
    db.put_plan(make_plan("plan-shared-keep", shared_tid, "SHARED_PLAN_KEEP", ts))?;
    db.put_dataset(DatasetSnapshot {
        name: "s3_shared_trace_ds".into(),
        version: 1,
        parent_version: None,
        description: "mixed shared-trace dataset in stateless S3".into(),
        created_ns: ts,
        items: vec![
            make_dataset_item("item-shared-alice-span", "ALICE_SPAN_DROP", Some(shared_tid), Some(alice_shared_sid)),
            make_dataset_item("item-shared-bob-span", "BOB_SPAN_KEEP", Some(shared_tid), Some(bob_shared_sid)),
            make_dataset_item("item-shared-trace-level", "SHARED_TRACE_KEEP", Some(shared_tid), None),
        ],
    })?;
    db.put_experiment(make_experiment("exp-shared-trace-keep", Some(shared_tid), ts))?;
    db.put_sensor_frame(make_sensor_frame(
        "frame-shared-keep",
        "ep-shared-keep",
        shared_tid,
        "SHARED_TASK_KEEP",
        ts,
    )?)?;
    db.put_rl_signal(make_rl_signal(
        "sig-shared-alice-span",
        shared_tid,
        Some(alice_shared_sid),
        "alice-span-drop",
        ts,
    ))?;
    db.put_rl_signal(make_rl_signal(
        "sig-shared-bob-span",
        shared_tid,
        Some(bob_shared_sid),
        "bob-span-keep",
        ts,
    ))?;
    db.put_rl_signal(make_rl_signal(
        "sig-shared-trace-level",
        shared_tid,
        None,
        "shared-trace-keep",
        ts,
    ))?;
    db.flush()?;
    db.compact_eval_lsm()?;

    let res = db.query("DELETE USER 'alice'")?;
    assert_eq!(res.rows[0][1].as_i64(), Some(2), "alice exclusive + alice shared remote spans purged");
    // 6 exclusive-trace records + 1 alice memory + 1 alice shared-span dataset item + 1 alice shared-span RL signal = 9.
    assert_eq!(res.rows[0][3].as_i64(), Some(9), "exact lsm_records_purged count");

    // Exclusive Alice trace is completely gone; Bob's exclusive trace stays intact.
    assert!(db.get_trace_spans(&alice_tid)?.is_empty());
    assert_eq!(db.get_trace_spans(&bob_tid)?.len(), 1);
    assert!(db.query("SELECT memory_id FROM memories WHERE user_id = 'alice'")?.rows.is_empty());
    assert!(db.export_lerobot_episode("ep-alice").is_err());
    assert_eq!(
        db.export_lerobot_episode("ep-bob")?.get("task").and_then(JsonValue::as_str),
        Some("BOB_TASK_CONTROL")
    );

    // Shared trace: Bob's span and ALL shared/Bob trace-linked Eval LSM records MUST survive!
    let shared_spans = db.get_trace_spans(&shared_tid)?;
    assert_eq!(shared_spans.len(), 1);
    assert_eq!(shared_spans[0].span_id, bob_shared_sid);

    let plans_res = db.query("SELECT plan_id FROM plans")?;
    let mut plan_ids: Vec<&str> = plans_res
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    plan_ids.sort_unstable();
    assert_eq!(plan_ids, vec!["plan-bob", "plan-shared-keep"]);

    let s3_ds_res = db.query("SELECT item_id FROM dataset('s3_shared_trace_ds')")?;
    let s3_ds_ids: Vec<&str> = s3_ds_res
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    assert_eq!(s3_ds_ids, vec!["item-shared-bob-span", "item-shared-trace-level"]);

    let exp_res = db.query("SELECT experiment_id FROM experiments")?;
    let mut exp_ids: Vec<&str> = exp_res
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    exp_ids.sort_unstable();
    assert_eq!(
        exp_ids,
        vec!["exp-bob-linked", "exp-shared-trace-keep", "exp-shared-unlinked"]
    );

    let frame_res = db.query("SELECT frame_id FROM sensor_frames")?;
    let mut frame_ids: Vec<&str> = frame_res
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    frame_ids.sort_unstable();
    assert_eq!(frame_ids, vec!["frame-bob", "frame-shared-keep"]);

    let sig_res = db.query("SELECT signal_id FROM rl_signals")?;
    let mut sig_ids: Vec<&str> = sig_res
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    sig_ids.sort_unstable();
    assert_eq!(
        sig_ids,
        vec!["sig-bob", "sig-shared-bob-span", "sig-shared-trace-level"]
    );
    Ok(())
}

#[test]
fn restore_from_backup_with_erasure_ledger_reapplies_legacy_empty_user_without_touching_unattributed_datasets() -> Result<()> {
    let dir = TestDir::new("ledger_empty_user");
    let alice_tid = TraceId::new_random();
    let bob_tid = TraceId::new_random();
    let backup_dir = dir.root.join("backup");
    let restore_dir = dir.root.join("restored");
    let master_key = [0x42u8; 32];

    let open_sealed = |path: &Path| -> Result<TrajectDb> {
        let mut cfg = DbConfig::new(path);
        cfg.copy_allowed_dir = Some(dir.root.clone());
        cfg.key_ring = Some(trajectdb::crypto::aead::KeyRing::new(1, master_key));
        TrajectDb::open(cfg)
    };

    {
        let db = open_sealed(&dir.data)?;
        let mut empty_mem = MemoryRecord::from_json(&json::parse(
            r#"{"memory_id":"mem-legacy-empty","user_id":"","content":"legacy empty user"}"#,
        )?)?;
        empty_mem.recorded_ns = 1_700_000_000_000_000_000;
        db.put_memory(empty_mem)?;
        db.put_score(EvalScore {
            score_id: "sc-legacy-zero".into(),
            trace_id: TraceId::ZERO,
            span_id: None,
            name: "q".into(),
            value_num: Some(1.0),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Human,
            evaluator_version: String::new(),
            rationale: "legacy zero".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: 1_700_000_000_000_000_000,
            version_ns: 1_700_000_000_000_000_000,
        })?;
        seed_alice_and_bob_sst_state(&db, alice_tid, bob_tid, 1_700_000_000_000_000_000)?;
        db.backup_to(&backup_dir)?;
        let last_lsn = db.wal_last_lsn();
        drop(db);

        // Append legacy empty-user GdprPurgeUser and legacy zero-trace GdprPurgeTrace records
        // to the ledger WAL (as older builds allowed), then reopen and run DELETE USER 'alice'.
        {
            let (mut wal, _, _) = WriteAheadLog::open_with_keyring(
                dir.data.join("wal"),
                1 << 20,
                SyncMode::Always,
                Some(trajectdb::crypto::aead::KeyRing::new(1, master_key)),
            )?;
            wal.fast_forward_lsn(last_lsn);
            wal.append(WalRecordType::GdprPurgeUser, &v2_payload(10, ""))?;
            wal.append(
                WalRecordType::GdprPurgeTrace,
                &v2_payload(10, &TraceId::ZERO.to_hex()),
            )?;
            drop(wal);
        }
        let db = open_sealed(&dir.data)?;
        db.query("DELETE USER 'alice'")?;
        drop(db);
    }

    let mut restore_cfg = DbConfig::new(&restore_dir);
    restore_cfg.copy_allowed_dir = Some(dir.root.clone());
    restore_cfg.key_ring = Some(trajectdb::crypto::aead::KeyRing::new(1, master_key));
    let report =
        TrajectDb::restore_from_backup_with_erasure_ledger(&backup_dir, &dir.data, restore_cfg)?;
    assert_eq!(
        report.user_erasures_reapplied, 2,
        "both legacy empty-user and alice erasures must re-apply cleanly without InvalidArgument"
    );
    assert_eq!(
        report.trace_purges_reapplied, 1,
        "legacy zero-trace purge must re-apply cleanly without InvalidArgument"
    );

    let restored = open_sealed(&restore_dir)?;
    assert!(
        restored.query("SELECT memory_id FROM memories WHERE user_id = ''")?.rows.is_empty(),
        "legacy empty-user memory must be re-erased from backup"
    );
    assert!(
        restored.query("SELECT score_id FROM scores")?.rows.is_empty(),
        "legacy zero-trace score must be re-erased from backup"
    );
    // `assert_alice_gone_and_bob_intact` also asserts `item-unattributed` in `shared_ds` survived!
    assert_alice_gone_and_bob_intact(&restored, alice_tid, bob_tid)
}

#[test]
fn delete_user_and_purge_trace_erase_future_dated_checkpoints_across_vacuum_reopen_and_backup()
-> Result<()> {
    for by_trace in [false, true] {
        let dir = TestDir::new(if by_trace {
            "future_cp_trace"
        } else {
            "future_cp_user"
        });
        let alice_tid = TraceId::new_random();
        let alice_sid = SpanId::new_random();
        let bob_tid = TraceId::new_random();
        let bob_sid = SpanId::new_random();

        let db = dir.open()?;
        db.ingest_span(make_span(alice_tid, alice_sid, "alice", "alice-cp"))?;
        db.ingest_span(make_span(bob_tid, bob_sid, "bob", "bob-cp"))?;
        let cp_alice = ReplayCheckpoint {
            checkpoint_id: "cp-alice-future".into(),
            trace_id: alice_tid,
            span_id: alice_sid,
            step_index: 0,
            context_dag_head: None,
            env_state_ref: None,
            scratchpad_ref: None,
            cassettes: Vec::new(),
            created_ns: FUTURE,
        };
        let cp_bob = ReplayCheckpoint {
            checkpoint_id: "cp-bob-future".into(),
            trace_id: bob_tid,
            span_id: bob_sid,
            step_index: 0,
            context_dag_head: None,
            env_state_ref: None,
            scratchpad_ref: None,
            cassettes: Vec::new(),
            created_ns: FUTURE,
        };
        let lsn = db.wal_last_lsn();
        db.apply_replicated_wal_entries(vec![
            WalEntry {
                lsn: lsn + 1,
                record_type: WalRecordType::Checkpoint,
                payload: cp_alice.encode_bin(),
            },
            WalEntry {
                lsn: lsn + 2,
                record_type: WalRecordType::Checkpoint,
                payload: cp_bob.encode_bin(),
            },
        ])?;
        db.flush()?;
        db.compact_eval_lsm()?;
        assert_eq!(db.query("SELECT checkpoint_id FROM checkpoints")?.rows.len(), 2);

        let res = if by_trace {
            db.query(&format!("PURGE TRACE '{}'", alice_tid.to_hex()))?
        } else {
            db.query("DELETE USER 'alice'")?
        };
        assert_eq!(res.rows[0][3].as_i64(), Some(1), "future checkpoint counted in lsm_records_purged");

        let assert_only_bob = |d: &TrajectDb| -> Result<()> {
            let rows = d.query("SELECT checkpoint_id FROM checkpoints")?;
            assert_eq!(rows.rows.len(), 1, "only bob future checkpoint must remain: {:?}", rows.rows);
            assert_eq!(rows.rows[0][0].as_str(), Some("cp-bob-future"));
            Ok(())
        };
        assert_only_bob(&db)?;

        db.query("VACUUM")?;
        drop(db);
        let db = dir.open()?;
        assert_only_bob(&db)?;

        let backup_dir = dir.root.join("backup");
        let restore_dir = dir.root.join("restored");
        db.backup_to(&backup_dir)?;
        drop(db);
        TrajectDb::restore_from_backup(&backup_dir, &restore_dir)?;
        let restored = TestDir::open_path(&restore_dir, &dir.root)?;
        assert_only_bob(&restored)?;
    }
    Ok(())
}

#[test]
fn literal_dev_format_v3_and_24byte_rebalance_prune_aux_wal_preserve_dev_semantics_on_replay_and_follower()
-> Result<()> {
    fn encode_literal_dev_v3(floor: u64, target: &str, keys: &[(&str, u64)]) -> Vec<u8> {
        let mut out = b"V3\0".to_vec();
        trajectdb::codec::varint::encode_u64(floor, &mut out);
        trajectdb::codec::varint::encode_u64(target.len() as u64, &mut out);
        out.extend_from_slice(target.as_bytes());
        for &(key, ver) in keys {
            trajectdb::codec::varint::encode_u64(ver - floor, &mut out);
            trajectdb::codec::varint::encode_u64(key.len() as u64, &mut out);
            out.extend_from_slice(key.as_bytes());
        }
        out
    }

    fn encode_literal_24byte_rebalance_aux(ver: u64, tid: TraceId) -> Vec<u8> {
        let mut out = Vec::with_capacity(24);
        out.extend_from_slice(&ver.to_le_bytes());
        out.extend_from_slice(&tid.0);
        assert_eq!(out.len(), 24);
        out
    }

    // Part A: Literal dev-format V3 GdprPurgeTrace (NO TDB_EVAL_DEL_V1 marker) on BOTH startup
    // WAL replay AND follower apply must keep exact dev semantics: erase span + V3 keys, and
    // leave future-dated ReplayCheckpoint (created_ns = FUTURE > floor) intact!
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_aux = TraceId::new_random();
    let ts = 1_700_000_000_000_000_000u64;
    let floor = ts + 1000;

    let seed_dev_fixture = |db: &TrajectDb| -> Result<()> {
        db.ingest_span(make_span(tid, sid, "alice", "dev-v3-op"))?;
        let mut mem = MemoryRecord::from_json(&json::parse(&format!(
            r#"{{"memory_id":"m-dev-v3","user_id":"alice","source_trace_id":"{}","content":"drop"}}"#,
            tid.to_hex()
        ))?)?;
        mem.recorded_ns = ts;
        db.put_memory(mem)?;
        let cp = ReplayCheckpoint {
            checkpoint_id: "cp-dev-future".into(),
            trace_id: tid,
            span_id: sid,
            step_index: 0,
            context_dag_head: None,
            env_state_ref: None,
            scratchpad_ref: None,
            cassettes: Vec::new(),
            created_ns: FUTURE,
        };
        let lsn = db.wal_last_lsn();
        db.apply_replicated_wal_entries(vec![WalEntry {
            lsn: lsn + 1,
            record_type: WalRecordType::Checkpoint,
            payload: cp.encode_bin(),
        }])?;
        db.put_rl_signal(make_rl_signal(
            "sig-aux-24",
            tid_aux,
            None,
            "aux-24",
            ts,
        ))?;
        db.flush()?;
        db.compact_eval_lsm()?;
        Ok(())
    };

    let v3_payload = encode_literal_dev_v3(floor, &tid.to_hex(), &[("7:m-dev-v3", floor)]);
    let aux24_payload = encode_literal_24byte_rebalance_aux(floor, tid_aux);

    // 1. Startup WAL replay of literal dev-format records.
    {
        let dir = TestDir::new("literal_dev_startup_replay");
        let last_lsn = {
            let db = dir.open()?;
            seed_dev_fixture(&db)?;
            db.wal_last_lsn()
        };
        {
            let (mut wal, _, _) = WriteAheadLog::open(dir.data.join("wal"), 1 << 20, SyncMode::Always)?;
            wal.fast_forward_lsn(last_lsn);
            wal.append(WalRecordType::GdprPurgeTrace, &v3_payload)?;
            wal.append(WalRecordType::RebalancePruneAux, &aux24_payload)?;
            drop(wal);
        }
        let db = dir.open()?;
        assert!(db.get_trace_spans(&tid)?.is_empty());
        assert!(db.query("SELECT memory_id FROM memories")?.rows.is_empty());
        assert_eq!(
            db.query("SELECT checkpoint_id FROM checkpoints")?.rows.len(),
            1,
            "literal dev-format V3 without TDB_EVAL_DEL_V1 must NOT erase future checkpoint on replay"
        );
        assert!(
            db.query("SELECT signal_id FROM rl_signals")?.rows.is_empty(),
            "literal 24-byte RebalancePruneAux must still prune trace aux RL signals on replay"
        );
    }

    // 2. Follower apply_replicated_wal_entries of literal dev-format records.
    {
        let dir = TestDir::new("literal_dev_follower_apply");
        let db = dir.open()?;
        seed_dev_fixture(&db)?;
        let lsn = db.wal_last_lsn();
        db.apply_replicated_wal_entries(vec![
            WalEntry {
                lsn: lsn + 1,
                record_type: WalRecordType::GdprPurgeTrace,
                payload: v3_payload,
            },
            WalEntry {
                lsn: lsn + 2,
                record_type: WalRecordType::RebalancePruneAux,
                payload: aux24_payload,
            },
        ])?;
        assert!(db.get_trace_spans(&tid)?.is_empty());
        assert!(db.query("SELECT memory_id FROM memories")?.rows.is_empty());
        assert_eq!(
            db.query("SELECT checkpoint_id FROM checkpoints")?.rows.len(),
            1,
            "literal dev-format V3 without TDB_EVAL_DEL_V1 must NOT erase future checkpoint on follower"
        );
        assert!(
            db.query("SELECT signal_id FROM rl_signals")?.rows.is_empty(),
            "literal 24-byte RebalancePruneAux must still prune trace aux RL signals on follower"
        );
    }

    // 3. Contrast: level-2 / direct purge emits explicit TDB_EVAL_DEL_V1 marker ahead of V3,
    // so a WAL-shipping follower (even across separate pages!) DOES erase the future checkpoint!
    {
        let leader_dir = TestDir::new("level2_marker_leader");
        let follower_dir = TestDir::new("level2_marker_follower");
        let leader = leader_dir.open()?;
        let follower = follower_dir.open()?;
        let l_tid = TraceId::new_random();
        let l_sid = SpanId::new_random();
        leader.ingest_span(make_span(l_tid, l_sid, "alice", "l2-op"))?;
        let cp = ReplayCheckpoint {
            checkpoint_id: "cp-l2-future".into(),
            trace_id: l_tid,
            span_id: l_sid,
            step_index: 0,
            context_dag_head: None,
            env_state_ref: None,
            scratchpad_ref: None,
            cassettes: Vec::new(),
            created_ns: FUTURE,
        };
        let lsn = leader.wal_last_lsn();
        leader.apply_replicated_wal_entries(vec![WalEntry {
            lsn: lsn + 1,
            record_type: WalRecordType::Checkpoint,
            payload: cp.encode_bin(),
        }])?;
        follower.apply_replicated_wal_entries(leader.wal_entries_since(0, 100)?)?;
        let before = leader.wal_last_lsn();
        leader.purge_trace(&l_tid)?;
        let purge_entries = leader.wal_entries_since(before, 100)?;
        assert_eq!(
            purge_entries.len(),
            1,
            "level-2 PURGE TRACE without dataset rewrites must emit one self-contained V3 record"
        );
        assert!(
            purge_entries[0].record_type == WalRecordType::GdprPurgeTrace
                && purge_entries[0].payload.starts_with(b"V3\0"),
            "level-2 PURGE TRACE must emit single V3 payload carrying checkpoint tombstone"
        );
        assert!(
            !purge_entries.iter().any(|e| e.record_type == WalRecordType::RebalancePruneAux),
            "level-2 PURGE TRACE must not emit RebalancePruneAux"
        );
        // Ship ONE entry per page to prove self-contained extended V3 record works across pagination!
        for entry in purge_entries {
            follower.apply_replicated_wal_entries(vec![entry])?;
        }
        assert!(
            follower.query("SELECT checkpoint_id FROM checkpoints")?.rows.is_empty(),
            "follower receiving self-contained extended V3 record must erase future checkpoint"
        );
    }
    Ok(())
}

#[test]
fn spanless_multi_user_trace_and_other_user_eval_rows_never_mark_trace_exclusive() -> Result<()> {
    let dir = TestDir::new("spanless_multi_user_trace");
    let db = dir.open()?;
    let ts = 1_700_000_000_000_000_000u64;

    // Trace A: ZERO live spans, Alice Memory + Bob Memory + trace-linked Plan/Dataset/Exp/Frame/RL.
    let spanless_shared_tid = TraceId::new_random();
    let mut a_mem_1 = MemoryRecord::from_json(&json::parse(&format!(
        r#"{{"memory_id":"m-alice-spanless","user_id":"alice","source_trace_id":"{}","content":"alice"}}"#,
        spanless_shared_tid.to_hex()
    ))?)?;
    a_mem_1.recorded_ns = ts;
    db.put_memory(a_mem_1)?;
    let mut b_mem_1 = MemoryRecord::from_json(&json::parse(&format!(
        r#"{{"memory_id":"m-bob-spanless","user_id":"bob","source_trace_id":"{}","content":"bob"}}"#,
        spanless_shared_tid.to_hex()
    ))?)?;
    b_mem_1.recorded_ns = ts;
    db.put_memory(b_mem_1)?;
    db.put_plan(make_plan("plan-spanless-shared", spanless_shared_tid, "KEEP_SPANLESS_SHARED", ts))?;
    db.put_dataset(DatasetSnapshot {
        name: "spanless_ds".into(),
        version: 1,
        parent_version: None,
        description: String::new(),
        created_ns: ts,
        items: vec![make_dataset_item(
            "item-spanless-shared",
            "KEEP_SPANLESS",
            Some(spanless_shared_tid),
            None,
        )],
    })?;
    db.put_experiment(make_experiment("exp-spanless-shared", Some(spanless_shared_tid), ts))?;
    db.put_sensor_frame(make_sensor_frame(
        "frame-spanless-shared",
        "ep-spanless-shared",
        spanless_shared_tid,
        "KEEP_TASK",
        ts,
    )?)?;
    db.put_rl_signal(make_rl_signal(
        "sig-spanless-shared",
        spanless_shared_tid,
        None,
        "keep-v",
        ts,
    ))?;

    // Trace B: ZERO live spans, ONLY Alice Memory + unattributed PlanGraph (no Bob rows at all).
    let spanless_no_bob_tid = TraceId::new_random();
    let mut a_mem_2 = MemoryRecord::from_json(&json::parse(&format!(
        r#"{{"memory_id":"m-alice-spanless-only","user_id":"alice","source_trace_id":"{}","content":"alice2"}}"#,
        spanless_no_bob_tid.to_hex()
    ))?)?;
    a_mem_2.recorded_ns = ts;
    db.put_memory(a_mem_2)?;
    db.put_plan(make_plan("plan-spanless-no-bob", spanless_no_bob_tid, "KEEP_SPANLESS_ONLY", ts))?;

    // Trace C: Alice has the ONLY live span, ZERO Bob spans, Bob owns a MemoryRecord referencing C.
    // Because Alice is the sole span owner on C, trace-linked unowned rows (plan, span-less dataset
    // item, RL signal, sensor frame) MUST be erased while Bob's explicit MemoryRecord survives.
    let cross_owner_tid = TraceId::new_random();
    db.ingest_span(make_span(cross_owner_tid, SpanId::new_random(), "alice", "alice-cross"))?;
    let mut b_mem_cross = MemoryRecord::from_json(&json::parse(&format!(
        r#"{{"memory_id":"m-bob-cross-eval","user_id":"bob","source_trace_id":"{}","content":"bob cross"}}"#,
        cross_owner_tid.to_hex()
    ))?)?;
    b_mem_cross.recorded_ns = ts;
    db.put_memory(b_mem_cross)?;
    db.put_plan(make_plan("plan-cross-owner", cross_owner_tid, "ERASE_CROSS_OWNER", ts))?;
    db.put_dataset(DatasetSnapshot {
        name: "cross_owner_ds".into(),
        version: 1,
        parent_version: None,
        description: String::new(),
        created_ns: ts,
        items: vec![make_dataset_item(
            "item-cross-owner",
            "ERASE_CROSS_OWNER",
            Some(cross_owner_tid),
            None,
        )],
    })?;
    db.put_rl_signal(make_rl_signal(
        "sig-cross-owner",
        cross_owner_tid,
        None,
        "erase-cross",
        ts,
    ))?;
    db.put_sensor_frame(make_sensor_frame(
        "frame-cross-owner",
        "ep-cross-owner",
        cross_owner_tid,
        "ERASE_CROSS_OWNER",
        ts,
    )?)?;

    db.flush()?;
    db.compact_eval_lsm()?;

    db.query("DELETE USER 'alice'")?;
    db.query("VACUUM")?;
    drop(db);

    let db = dir.open()?;
    // Alice's span and Alice's own user_id="alice" memories are gone.
    assert!(db.get_trace_spans(&cross_owner_tid)?.is_empty());
    assert!(db.query("SELECT memory_id FROM memories WHERE user_id = 'alice'")?.rows.is_empty());

    // Bob's memories survive (including the one referencing Trace C).
    let bob_mems = db.query("SELECT memory_id FROM memories WHERE user_id = 'bob'")?;
    assert_eq!(bob_mems.rows.len(), 2);

    // Span-less plans survive, while Trace C's unowned trace-linked rows are erased.
    let plans_res = db.query("SELECT plan_id FROM plans")?;
    let mut plan_ids: Vec<&str> = plans_res.rows.iter().filter_map(|r| r[0].as_str()).collect();
    plan_ids.sort_unstable();
    assert_eq!(
        plan_ids,
        vec!["plan-spanless-no-bob", "plan-spanless-shared"]
    );
    assert!(
        db.query("SELECT item_id FROM dataset('cross_owner_ds')")?.rows.is_empty(),
        "span-less dataset item on Alice's sole-span trace C must be erased"
    );
    assert_eq!(
        db.query("SELECT item_id FROM dataset('spanless_ds')")?.rows.len(),
        1
    );
    assert_eq!(db.query("SELECT experiment_id FROM experiments")?.rows.len(), 1);
    assert_eq!(db.query("SELECT frame_id FROM sensor_frames")?.rows.len(), 1);
    assert_eq!(db.query("SELECT signal_id FROM rl_signals")?.rows.len(), 1);
    Ok(())
}

#[test]
fn dev_zero_trace_gdpr_purge_trace_wal_matches_dev_on_replay_and_later_erase() -> Result<()> {
    let dir = TestDir::new("dev_zero_trace_replay_parity");
    let ts = 1_700_000_000_000_000_000u64;
    let floor = ts + 1000;
    let zero_hex = TraceId::ZERO.to_hex();

    let (last_lsn, score_key) = {
        let db = dir.open()?;
        let sc = EvalScore {
            score_id: "sc-zero-dev".into(),
            trace_id: TraceId::ZERO,
            span_id: None,
            name: "q".into(),
            value_num: Some(1.0),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Human,
            evaluator_version: String::new(),
            rationale: "keep".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: ts,
            version_ns: ts,
        };
        let key = format!("1:{}", sc.lsm_key());
        db.put_score(sc)?;
        db.flush()?;
        db.compact_eval_lsm()?;
        (db.wal_last_lsn(), key)
    };

    let mut v3_zero = b"V3\0".to_vec();
    trajectdb::codec::varint::encode_u64(floor, &mut v3_zero);
    trajectdb::codec::varint::encode_u64(zero_hex.len() as u64, &mut v3_zero);
    v3_zero.extend_from_slice(zero_hex.as_bytes());
    trajectdb::codec::varint::encode_u64(0, &mut v3_zero);
    trajectdb::codec::varint::encode_u64(score_key.len() as u64, &mut v3_zero);
    v3_zero.extend_from_slice(score_key.as_bytes());

    {
        let (mut wal, _, _) = WriteAheadLog::open(dir.data.join("wal"), 1 << 20, SyncMode::Always)?;
        wal.fast_forward_lsn(last_lsn);
        wal.append(WalRecordType::GdprPurgeTrace, &v3_zero)?;
        drop(wal);
    }
    let db = dir.open()?;
    assert_eq!(
        db.query("SELECT score_id FROM scores")?.rows.len(),
        1,
        "zero-trace GdprPurgeTrace replay must keep score, matching dev"
    );
    drop(db);

    // LaterErase sub-case (object-store primary mount): a zero-trace GdprPurgeTrace following a
    // segment FlushMarker must NOT exempt an uncovered zero-trace span from the LSN-reuse guard
    // (matching dev's `.filter(|tid| !tid.is_zero())`), whereas a non-zero trace purge does.
    let le_dir = TestDir::new("dev_zero_trace_later_erase");
    let le_objects = le_dir.root.join("objects");
    let mut le_cfg = DbConfig::new(&le_dir.data);
    le_cfg.object_store_primary = true;
    le_cfg.node_id = "zero-trace-le-writer".into();
    le_cfg.cold_store = Some(Arc::new(LocalFsObjectStore::new(&le_objects)?));
    let covered_tid = TraceId::new_random();
    let covered_sid = SpanId::new_random();
    {
        let db = TrajectDb::open(le_cfg.clone())?;
        let mut batch = Vec::with_capacity(100);
        batch.push(make_span(covered_tid, covered_sid, "alice", "covered-op"));
        for i in 1..100 {
            batch.push(make_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "alice",
                &format!("pad-{i}"),
            ));
        }
        db.ingest_spans(batch)?;
        db.flush()?;
    }
    fs::rename(le_dir.data.join("wal"), le_dir.root.join("initial-wal"))?;
    {
        let (mut wal, _, _) =
            WriteAheadLog::open(le_dir.data.join("wal"), 65536, SyncMode::Always)?;
        wal.checkpoint_and_prune(50)?;
        // Covered span present in the mounted segment.
        wal.append(
            WalRecordType::Span,
            &make_span(covered_tid, covered_sid, "alice", "covered-op").encode_bin(),
        )?;
        // Uncovered zero-trace span that a later zero-trace GdprPurgeTrace must NOT exempt.
        wal.append(
            WalRecordType::Span,
            &make_span(TraceId::ZERO, SpanId::new_random(), "alice", "uncovered-zero")
                .encode_bin(),
        )?;
        let mut v3_zero_le = b"V3\0".to_vec();
        trajectdb::codec::varint::encode_u64(floor, &mut v3_zero_le);
        trajectdb::codec::varint::encode_u64(zero_hex.len() as u64, &mut v3_zero_le);
        v3_zero_le.extend_from_slice(zero_hex.as_bytes());
        wal.append(WalRecordType::GdprPurgeTrace, &v3_zero_le)?;
        // Cross the local flushed_lsn=100 watermark so the FlushMarker LaterErase check runs.
        wal.fast_forward_lsn(120);
        wal.append(
            WalRecordType::Span,
            &make_span(TraceId::new_random(), SpanId::new_random(), "alice", "tail-op")
                .encode_bin(),
        )?;
    }
    let err = match TrajectDb::open(le_cfg) {
        Ok(_) => panic!("zero-trace GdprPurgeTrace must not exempt zero-trace spans in LaterErase"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("WAL LSN reuse detected"),
        "expected WAL LSN reuse refusal matching dev, got: {err}"
    );
    Ok(())
}

/// Verify single-frame extended `V3\0` GDPR WAL compatibility invariants:
/// 1. Direct `DELETE USER` emits ONE `V3\0` `GdprPurgeUser` frame (no `V4\0\xFF`, no type-36 Aux)
///    and immediately flushes Eval LSM tombstones into `.tsst` so a rollback reader that skips
///    `V3\0` WAL records (e.g. v1.12.0) still sees zero Alice rows with no manual `db.flush()`.
/// 2. A strict legacy `dev` V3 decoder (allowing only `1|7|10|11|18|19|20|21`) rejects extended
///    `V3\0` records with `Corruption` (failing closed on `dev` WAL followers rather than silently
///    dropping extended erasures).
/// 3. Archived extended `V3\0` records in `wal_archive/` survive tape-ledger backfill cleanly.
/// 4. Level-1 Multi-Raft apply emits strictly legacy V3 keys accepted by the `dev` V3 decoder.
#[test]
fn extended_v3_wal_format_flushes_sst_for_rollback_fails_closed_on_dev_v3_decoder_and_survives_wal_archive_backfill()
-> Result<()> {
    use trajectdb::cluster::apply_level::{ApplyLevelScope, LEVEL_GDPR_TRACE_LINKED_LSM_ERASURE};

    fn strict_dev_v3_accepts(payload: &[u8]) -> Result<bool> {
        let Some(data) = payload.strip_prefix(b"V3\0") else {
            return Ok(false);
        };
        let mut pos = 0usize;
        let floor = trajectdb::codec::varint::decode_u64(data, &mut pos)?;
        let target_len = usize::try_from(trajectdb::codec::varint::decode_u64(data, &mut pos)?)
            .map_err(|_| DbError::Corruption("len".into()))?;
        let target_end = pos + target_len;
        std::str::from_utf8(
            data.get(pos..target_end)
                .ok_or_else(|| DbError::Corruption("target".into()))?,
        )
        .map_err(|_| DbError::Corruption("utf8".into()))?;
        pos = target_end;
        while pos < data.len() {
            let delta = trajectdb::codec::varint::decode_u64(data, &mut pos)?;
            let _ver = floor
                .checked_add(delta)
                .ok_or_else(|| DbError::Corruption("overflow".into()))?;
            let klen = usize::try_from(trajectdb::codec::varint::decode_u64(data, &mut pos)?)
                .map_err(|_| DbError::Corruption("klen".into()))?;
            let kend = pos + klen;
            let key = std::str::from_utf8(
                data.get(pos..kend)
                    .ok_or_else(|| DbError::Corruption("key".into()))?,
            )
            .map_err(|_| DbError::Corruption("kutf8".into()))?;
            pos = kend;
            if !matches!(
                key.split_once(':'),
                Some(("1" | "7" | "10" | "11" | "18" | "19" | "20" | "21", _))
            ) {
                return Err(DbError::Corruption("invalid GDPR WAL payload".into()));
            }
        }
        Ok(true)
    }

    let dir = TestDir::new("ext_v3_rollback_and_backfill");
    let alice_tid = TraceId::new_random();
    let bob_tid = TraceId::new_random();
    let db = dir.open()?;
    seed_alice_and_bob_sst_state(&db, alice_tid, bob_tid, FUTURE)?;

    let before = db.wal_last_lsn();
    // Run DELETE USER with NO manual `db.flush()` afterwards.
    db.delete_user_data("alice")?;
    let purge_entries = db.wal_entries_since(before, 100)?;
    assert!(
        purge_entries.iter().all(|e| (e.record_type as u8) <= 33),
        "must only emit v1.12.0-known record types (<= 33)"
    );
    let gdpr_entries: Vec<_> = purge_entries
        .iter()
        .filter(|e| e.record_type == WalRecordType::GdprPurgeUser)
        .collect();
    assert_eq!(gdpr_entries.len(), 1, "must emit exactly one GdprPurgeUser record");
    assert!(gdpr_entries[0].payload.starts_with(b"V3\0"));

    // A strict dev V3 decoder must fail closed with Corruption on extended keys rather than
    // silently returning None and keeping Alice's plan/frame/signal/experiment rows.
    let dev_err = strict_dev_v3_accepts(&gdpr_entries[0].payload)
        .expect_err("dev V3 decoder must fail closed on extended tombstone keys");
    assert!(matches!(dev_err, DbError::Corruption(_)));

    // Drop without calling `db.flush()` and inspect on-disk `.tsst` SSTs directly (simulating a
    // v1.12.0 rollback reader that skips V3 WAL records and reads Eval LSM SSTs).
    drop(db);
    let sst_only = EvalLsmStore::open(dir.data.join("eval_lsm"), 64 * 1024 * 1024)?;
    assert_eq!(
        sst_only.all_plans()?.iter().map(|p| p.plan_id.as_str()).collect::<Vec<_>>(),
        vec!["plan-bob"]
    );
    assert_eq!(
        sst_only
            .all_sensor_frames()?
            .iter()
            .map(|f| f.frame_id.as_str())
            .collect::<Vec<_>>(),
        vec!["frame-bob"]
    );
    assert_eq!(
        sst_only
            .all_rl_signals()?
            .iter()
            .map(|s| s.signal_id.as_str())
            .collect::<Vec<_>>(),
        vec!["sig-bob"]
    );
    let mut sst_exps: Vec<String> = sst_only
        .all_experiments()?
        .into_iter()
        .map(|e| e.experiment_id)
        .collect();
    sst_exps.sort_unstable();
    assert_eq!(sst_exps, vec!["exp-bob-linked", "exp-shared-unlinked"]);
    drop(sst_only);

    // Read-only open over retained extended V3 WAL must succeed without flushing to disk and
    // observe every extended erasure.
    let mut ro_cfg = DbConfig::new(&dir.data);
    ro_cfg.read_only = true;
    let ro_db = TrajectDb::open(ro_cfg)?;
    assert_alice_gone_and_bob_intact(&ro_db, alice_tid, bob_tid)?;
    drop(ro_db);

    // Force WAL archive rotation + tape-ledger backfill over the archived extended V3 purge.
    let db = dir.open()?;
    db.ingest_span(make_span(TraceId::new_random(), SpanId::new_random(), "bob", "archive-trigger"))?;
    db.flush()?;
    drop(db);
    let backfill_marker = dir.data.join("segments").join("tape_purges.span_delete_backfilled");
    if backfill_marker.exists() {
        fs::remove_file(&backfill_marker)?;
    }
    let reopened = dir.open()?;
    assert_alice_gone_and_bob_intact(&reopened, alice_tid, bob_tid)?;
    drop(reopened);

    // Level-1 apply must emit ONLY legacy V3 keys accepted by strict dev V3 decoder.
    let l1_dir = TestDir::new("l1_dev_v3_accepts");
    let l1_db = l1_dir.open()?;
    let l1_tid = TraceId::new_random();
    seed_alice_and_bob_sst_state(&l1_db, l1_tid, bob_tid, FUTURE)?;
    let before_l1 = l1_db.wal_last_lsn();
    {
        let _level = ApplyLevelScope::enter(LEVEL_GDPR_TRACE_LINKED_LSM_ERASURE - 1);
        l1_db.delete_user_data("alice")?;
    }
    let l1_entries = l1_db.wal_entries_since(before_l1, 100)?;
    let l1_gdpr: Vec<_> = l1_entries
        .iter()
        .filter(|e| e.record_type == WalRecordType::GdprPurgeUser)
        .collect();
    assert_eq!(l1_gdpr.len(), 1);
    assert!(
        strict_dev_v3_accepts(&l1_gdpr[0].payload)?,
        "level-1 DELETE USER must emit literal dev-accepted V3 payload"
    );
    Ok(())
}

#[test]
fn purge_trace_indexed_aux_removes_victim_and_preserves_survivor() -> Result<()> {
    let dir = TestDir::new("purge_trace_indexed_aux");
    let db = dir.open()?;
    let victim_tid = TraceId::new_random();
    let survivor_tid = TraceId::new_random();
    let base_ns: u64 = 1_700_000_000_000_000_000;

    // Seed background noise across multiple traces to exercise source-trace indexing.
    for i in 0..40u64 {
        let bg_tid = TraceId::new_random();
        db.put_sensor_frame(make_sensor_frame(
            &format!("bg-frame-{i}"),
            &format!("bg-ep-{i}"),
            bg_tid,
            "background-frame",
            base_ns + i,
        )?)?;
        db.create_media_track(make_media_track(
            &format!("bg-track-{i}"),
            "bg-user",
            bg_tid,
            base_ns + i,
        )?)?;
        db.put_rl_signal(make_rl_signal(
            &format!("bg-sig-{i}"),
            bg_tid,
            None,
            "bg",
            base_ns + i,
        ))?;
    }

    // Seed victim & survivor spans + plans + rl_signals + sensor_frames + media_tracks.
    db.ingest_span(make_span(victim_tid, SpanId::new_random(), "alice", "victim-op"))?;
    db.ingest_span(make_span(survivor_tid, SpanId::new_random(), "bob", "survivor-op"))?;
    db.put_plan(make_plan("plan-victim", victim_tid, "VICTIM_PLAN", base_ns + 100))?;
    db.put_plan(make_plan("plan-survivor", survivor_tid, "SURVIVOR_PLAN", base_ns + 101))?;
    db.put_rl_signal(make_rl_signal("sig-victim", victim_tid, None, "v", base_ns + 102))?;
    db.put_rl_signal(make_rl_signal("sig-survivor", survivor_tid, None, "s", base_ns + 103))?;
    db.put_sensor_frame(make_sensor_frame(
        "frame-victim",
        "ep-v",
        victim_tid,
        "VICTIM_FRAME",
        base_ns + 104,
    )?)?;
    db.put_sensor_frame(make_sensor_frame(
        "frame-survivor",
        "ep-s",
        survivor_tid,
        "SURVIVOR_FRAME",
        base_ns + 105,
    )?)?;
    db.create_media_track(make_media_track("track-victim", "alice", victim_tid, base_ns + 106)?)?;
    db.create_media_track(make_media_track("track-survivor", "bob", survivor_tid, base_ns + 107)?)?;
    db.flush()?;

    // Run PURGE TRACE twice on different traces (exercises lazy hydration + incremental O(1) index).
    db.query(&format!("PURGE TRACE '{}'", victim_tid.to_hex()))?;
    assert!(db.get_trace_spans(&victim_tid)?.is_empty());
    assert_eq!(db.get_trace_spans(&survivor_tid)?.len(), 1);

    // Re-add a new frame & track on a third trace AFTER index hydration to verify incremental updates!
    let late_tid = TraceId::new_random();
    db.ingest_span(make_span(late_tid, SpanId::new_random(), "carol", "late-op"))?;
    db.put_sensor_frame(make_sensor_frame(
        "frame-late",
        "ep-late",
        late_tid,
        "LATE_FRAME",
        base_ns + 200,
    )?)?;
    db.create_media_track(make_media_track("track-late", "carol", late_tid, base_ns + 201)?)?;
    db.query(&format!("PURGE TRACE '{}'", late_tid.to_hex()))?;

    // Verify all victim & late-trace aux records are gone while survivor & background remain intact.
    drop(db);
    let reopened = dir.open()?;
    let plans = reopened.query("SELECT plan_id FROM plans")?;
    let plan_ids: Vec<&str> = plans.rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert!(!plan_ids.contains(&"plan-victim"));
    assert!(plan_ids.contains(&"plan-survivor"));

    let frames = reopened.query("SELECT frame_id FROM sensor_frames")?;
    let frame_ids: Vec<&str> = frames.rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert!(!frame_ids.contains(&"frame-victim"));
    assert!(!frame_ids.contains(&"frame-late"));
    assert!(frame_ids.contains(&"frame-survivor"));
    assert!(frame_ids.len() >= 41, "survivor + 40 background frames must remain");

    let tracks = reopened.query("SELECT track_id FROM media_tracks")?;
    let track_ids: Vec<&str> = tracks.rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert!(!track_ids.contains(&"track-victim"));
    assert!(!track_ids.contains(&"track-late"));
    assert!(track_ids.contains(&"track-survivor"));
    assert!(track_ids.len() >= 41, "survivor + 40 background tracks must remain");

    let sigs = reopened.query("SELECT signal_id FROM rl_signals")?;
    let sig_ids: Vec<&str> = sigs.rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert!(!sig_ids.contains(&"sig-victim"));
    assert!(sig_ids.contains(&"sig-survivor"));
    Ok(())
}

#[test]
fn purge_trace_erases_sst_resident_aux_records_after_out_of_order_lww_write_and_delete() -> Result<()> {
    use trajectdb::storage::eval_lsm::EvalLsmStore;

    let dir = TestDir::new("purge_trace_sst_out_of_order_lww");
    let victim_tid = TraceId::new_random();
    let decoy_tid = TraceId::new_random();
    let dummy_tid = TraceId::new_random();
    let base_ns: u64 = 1_700_000_000_000_000_000;

    // 1. Direct EvalLsmStore test: SST-resident Memory/SensorFrame/MediaTrack at version T=10_000,
    //    hydrate TraceAuxIndex, then apply BOTH an older out-of-order delete (T=4_000) AND an
    //    older out-of-order put redirecting source trace (T=5_000). The SST revision MUST still
    //    be reported by TraceAuxIndex!
    {
        let lsm_dir = dir.root.join("lsm_unit");
        let mut lsm = EvalLsmStore::open(&lsm_dir, 64 * 1024)?;
        let mut mem_hi = MemoryRecord::from_json(&json::parse(
            r#"{"memory_id":"mem-sst-1","user_id":"alice","content":"SECRET_MEM"}"#,
        )?)?;
        mem_hi.source_trace_id = Some(victim_tid);
        mem_hi.recorded_ns = base_ns + 10_000;
        let frame_hi =
            make_sensor_frame("frame-sst-1", "ep-sst", victim_tid, "SECRET_FRAME", base_ns + 10_000)?;
        // `put_media_track` stamps `now_unix_nanos().max(start_ns)`, so place the SST winner at
        // `FUTURE + 10_000` to ensure subsequent older writes (`now_unix_nanos()`) lose LWW.
        let track_hi = make_media_track("track-sst-1", "alice", victim_tid, FUTURE + 10_000)?;

        lsm.put_memory(&mem_hi)?;
        lsm.put_sensor_frame(&frame_hi)?;
        lsm.put_media_track(&track_hi)?;
        lsm.flush()?;

        // Hydrate TraceAuxIndex while records reside in SST.
        assert_eq!(lsm.memory_ids_for_trace(&victim_tid)?, vec!["mem-sst-1"]);
        assert_eq!(lsm.sensor_frame_keys_for_trace(&victim_tid)?.len(), 1);
        assert_eq!(lsm.media_track_ids_for_trace(&victim_tid)?, vec!["track-sst-1"]);

        // Out-of-order older delete (T=4_000 < SST T=10_000) MUST NOT hide SST-resident records!
        lsm.delete_memory("mem-sst-1", base_ns + 4_000)?;
        lsm.delete_sensor_frame(&frame_hi.lsm_key(), base_ns + 4_000)?;
        lsm.delete_media_track("track-sst-1", base_ns + 4_000)?;
        assert_eq!(
            lsm.memory_ids_for_trace(&victim_tid)?,
            vec!["mem-sst-1"],
            "older delete must not drop SST-resident memory from TraceAuxIndex"
        );
        assert_eq!(
            lsm.sensor_frame_keys_for_trace(&victim_tid)?.len(),
            1,
            "older delete must not drop SST-resident sensor frame from TraceAuxIndex"
        );
        assert_eq!(
            lsm.media_track_ids_for_trace(&victim_tid)?,
            vec!["track-sst-1"],
            "older delete must not drop SST-resident media track from TraceAuxIndex"
        );

        // Out-of-order older put redirecting to `decoy_tid` (T=5_000 < SST T=10_000) MUST NOT
        // drop the SST-resident `victim_tid` mapping!
        let mut mem_lo = mem_hi.clone();
        mem_lo.source_trace_id = Some(decoy_tid);
        mem_lo.recorded_ns = base_ns + 5_000;
        let frame_lo =
            make_sensor_frame("frame-sst-1", "ep-sst", decoy_tid, "OLD_FRAME", base_ns + 5_000)?;
        let track_lo = make_media_track("track-sst-1", "alice", decoy_tid, base_ns + 5_000)?;
        lsm.put_memory(&mem_lo)?;
        lsm.put_sensor_frame(&frame_lo)?;
        lsm.put_media_track(&track_lo)?;
        assert_eq!(lsm.memory_ids_for_trace(&victim_tid)?, vec!["mem-sst-1"]);
        assert_eq!(lsm.sensor_frame_keys_for_trace(&victim_tid)?.len(), 1);
        assert_eq!(lsm.media_track_ids_for_trace(&victim_tid)?, vec!["track-sst-1"]);
    }

    // 2. End-to-end TrajectDb test: SST-resident Memory/MediaTrack + hydrated TraceAuxIndex +
    //    out-of-order older put redirecting source_trace_id + PURGE TRACE MUST erase the SST record!
    let db = dir.open()?;
    db.ingest_span(make_span(victim_tid, SpanId::new_random(), "alice", "victim-op"))?;
    let mut mem_hi = MemoryRecord::from_json(&json::parse(
        r#"{"memory_id":"mem-e2e-sst","user_id":"alice","content":"E2E_VICTIM_MEM"}"#,
    )?)?;
    mem_hi.source_trace_id = Some(victim_tid);
    mem_hi.recorded_ns = base_ns + 20_000;
    db.put_memory(mem_hi.clone())?;
    db.create_media_track(make_media_track("track-e2e-sst", "alice", victim_tid, FUTURE + 20_000)?)?;
    db.flush()?;
    db.compact_eval_lsm()?;

    // Warm TraceAuxIndex via an unrelated purge.
    db.query(&format!("PURGE TRACE '{}'", dummy_tid.to_hex()))?;

    // Out-of-order older writes redirecting to `decoy_tid` at T=5_000 (< SST T=20_000).
    let mut mem_lo = mem_hi;
    mem_lo.source_trace_id = Some(decoy_tid);
    mem_lo.recorded_ns = base_ns + 5_000;
    db.put_memory(mem_lo)?;
    db.create_media_track(make_media_track("track-e2e-sst", "alice", decoy_tid, base_ns + 5_000)?)?;

    // PURGE TRACE on `victim_tid` MUST erase both SST-resident records!
    db.query(&format!("PURGE TRACE '{}'", victim_tid.to_hex()))?;
    drop(db);

    let reopened = dir.open()?;
    let mems = reopened.query("SELECT memory_id FROM memories")?;
    let mem_ids: Vec<&str> = mems.rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert!(
        !mem_ids.contains(&"mem-e2e-sst"),
        "SST-resident memory record must be erased by PURGE TRACE after out-of-order older write"
    );
    let tracks = reopened.query("SELECT track_id FROM media_tracks")?;
    let track_ids: Vec<&str> = tracks.rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert!(
        !track_ids.contains(&"track-e2e-sst"),
        "SST-resident media track must be erased by PURGE TRACE after out-of-order older write"
    );
    Ok(())
}
