//! Snapshot relocation for mixed-generation tapes and retention archives.
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use trajectdb::cluster::apply_level::{ApplyLevelScope, LEVEL_BACKUP_STAGING_NAME};
use trajectdb::codec::json::{JsonValue, parse};
use trajectdb::error::DbError;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::backup::{create_backup, restore_backup, verify_backup};
use trajectdb::storage::tiering::{RetentionPolicy, StorageTier, TierManager};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

const START: u64 = 1_700_000_000_000_000_000;
const NOW: u64 = START + 5_000_000_000;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("tra204-snapshot-{}", SpanId::new_random()));
        fs::create_dir(&root).unwrap();
        Self(root.canonicalize().unwrap())
    }
    fn open(&self, dir: &Path) -> TrajectDb {
        let mut cfg = DbConfig::new(dir);
        cfg.copy_allowed_dir = Some(self.0.clone());
        cfg.auto_sketch_embeddings = false;
        TrajectDb::open(cfg).unwrap()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn insert(db: &TrajectDb, name: &str) {
    db.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        start_ns: START,
        end_ns: START + 1,
        ..Default::default()
    })
    .unwrap();
    db.flush().unwrap();
}

fn retention(db: &TrajectDb) -> String {
    insert(db, "retained");
    db.set_retention_policy(RetentionPolicy {
        tape_after_secs: Some(1),
        expire_after_secs: None,
        ..Default::default()
    })
    .unwrap();
    db.apply_retention(None, None, Some(NOW)).unwrap();
    let records = db.tier_records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].tier, StorageTier::ArchiveTape);
    records[0].tape_path.clone().unwrap()
}

fn read_json(p: &Path) -> JsonValue {
    parse(&fs::read_to_string(p).unwrap()).unwrap()
}

fn check_recovery(s: &Scratch, snap: &Path) {
    let dest = s.0.join("restored");
    let tape = dest.join(format!("tapes/retention_{NOW}.ttape"));
    verify_backup(snap).unwrap();
    restore_backup(snap, &dest).unwrap();
    assert!(tape.is_file());
    let db = s.open(&dest);
    assert_eq!(
        db.tier_records().unwrap()[0].tape_path.as_deref(),
        tape.to_str()
    );
    db.restore_from_tape(&tape).unwrap();
    assert_eq!(
        db.query("SELECT name FROM spans").unwrap().rows[0][0].as_str(),
        Some("retained")
    );
}

#[test]
fn external_record_first_cannot_shadow_a_local_tape() {
    let s = Scratch::new();
    let data = s.0.join("data");
    let outside = s.0.join("items.ttape");
    let local = data.join("backups/archived_tapes/0_items.ttape");
    let snap = s.0.join("snapshot");
    let dest = s.0.join("restored");
    let db = s.open(&data);
    insert(&db, "outside");
    db.archive_to_tape(&outside, None, true).unwrap();
    insert(&db, "inside");
    fs::create_dir_all(local.parent().unwrap()).unwrap();
    db.archive_to_tape(&local, None, true).unwrap();
    let records = db.tier_records().unwrap();
    assert_eq!(records.len(), 2);
    assert!(records[0].segment_id < records[1].segment_id);
    assert_eq!(records[0].tape_path.as_deref(), outside.to_str());
    assert_eq!(records[1].tape_path.as_deref(), local.to_str());
    db.backup_to(&snap).unwrap();
    drop(db);
    let backup = read_json(&snap.join("BACKUP_MANIFEST.json"));
    let mapped = backup.get("archived_tapes").unwrap();
    let outside_rel = mapped
        .get(outside.to_str().unwrap())
        .unwrap()
        .as_str()
        .unwrap();
    let local_rel = mapped
        .get(local.to_str().unwrap())
        .unwrap()
        .as_str()
        .unwrap();
    assert_ne!(
        outside_rel, local_rel,
        "distinct archives must never share an entry"
    );
    for (src, rel) in [(&local, local_rel), (&outside, outside_rel)] {
        assert_eq!(fs::read(src).unwrap(), fs::read(snap.join(rel)).unwrap());
    }
    fs::remove_dir_all(&data).unwrap();
    fs::remove_file(&outside).unwrap();
    verify_backup(&snap).unwrap();
    restore_backup(&snap, &dest).unwrap();
    let tiers = read_json(&dest.join("TIER_MANIFEST.json"));
    for rec in tiers.get("records").unwrap().as_array().unwrap() {
        assert!(rec.get("offload_hash").unwrap().as_str().is_some());
        let sid = rec.get("segment_id").unwrap().as_u64().unwrap();
        let refs = format!("tape_{sid}.refs");
        assert_eq!(
            fs::read(snap.join(&refs)).unwrap(),
            fs::read(dest.join(&refs)).unwrap()
        );
    }
    let db = s.open(&dest);
    db.restore_from_tape(dest.join(outside_rel)).unwrap();
    db.restore_from_tape(dest.join(local_rel)).unwrap();
    let names = db
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows;
    assert_eq!(
        names,
        vec![
            vec![JsonValue::String("inside".into())],
            vec![JsonValue::String("outside".into())]
        ]
    );
}

#[test]
fn complete_legacy_format_retention_snapshot_survives_source_removal() {
    let s = Scratch::new();
    let data = s.0.join("data");
    let snap = s.0.join("snapshot");
    let tape = retention(&s.open(&data));
    assert!(tape.ends_with(&format!("/tapes/retention_{NOW}.ttape")));
    // Older data directories had no segment hashes or tape root inventories.
    let p = data.join("TIER_MANIFEST.json");
    let JsonValue::Object(mut tiers) = read_json(&p) else {
        unreachable!()
    };
    let Some(JsonValue::Array(records)) = tiers.get_mut("records") else {
        unreachable!()
    };
    for entry in records {
        let JsonValue::Object(row) = entry else {
            unreachable!()
        };
        assert!(row.remove("offload_hash").is_some());
        let sid = row.get("segment_id").unwrap().as_u64().unwrap();
        fs::remove_file(data.join(format!("tape_{sid}.refs"))).unwrap();
    }
    fs::write(&p, JsonValue::Object(tiers).to_canonical_string()).unwrap();
    create_backup(&data, &snap).unwrap();
    // Older writers recorded only format, created_ns, files_count, total_bytes and files.
    let manifest = snap.join("BACKUP_MANIFEST.json");
    let JsonValue::Object(mut old) = read_json(&manifest) else {
        unreachable!()
    };
    assert!(old.remove("archived_tapes").is_some());
    old.remove("source_dir");
    assert_eq!(old.len(), 5);
    fs::write(&manifest, JsonValue::Object(old).to_canonical_string()).unwrap();
    fs::remove_dir_all(data).unwrap();
    check_recovery(&s, &snap);
}

#[test]
fn source_relative_retention_name_does_not_depend_on_working_directory() {
    let s = Scratch::new();
    let data = s.0.join("data");
    let snap = s.0.join("snapshot");
    let raw = retention(&s.open(&data));
    let mut tm = TierManager::open(&data).unwrap();
    let rel = Path::new(&raw)
        .strip_prefix(&data)
        .unwrap()
        .to_str()
        .unwrap();
    tm.records.values_mut().next().unwrap().tape_path = Some(rel.into());
    tm.save().unwrap();
    create_backup(&data, &snap).unwrap();
    fs::remove_dir_all(data).unwrap();
    check_recovery(&s, &snap);
}

#[test]
fn relative_data_directory_with_retention_tape_can_move() {
    // Give this test its own working directory without changing the parent
    // process's cwd or requiring a writable checkout.
    const CHILD: &str = "TRAJECTDB_RELATIVE_SNAPSHOT_CHILD";
    const NAME: &str = "relative_data_directory_with_retention_tape_can_move";
    if std::env::var_os(CHILD).is_none() {
        // Suite binaries name the test by its module path without the crate.
        let exact = match module_path!().split_once("::") {
            Some((_, module)) => format!("{module}::{NAME}"),
            None => NAME.to_string(),
        };
        let parent = Scratch::new();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &exact])
            .current_dir(&parent.0)
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        assert!(
            String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{result:?}"
        );
        return;
    }
    let relative = PathBuf::from(format!("tra204-snapshot-{}", SpanId::new_random()));
    fs::create_dir(&relative).unwrap();
    let s = Scratch(relative.canonicalize().unwrap());
    let data = relative.join("data");
    let snap = s.0.join("snapshot");
    let raw = retention(&s.open(&data));
    assert!(Path::new(&raw).starts_with(&data), "{raw}");
    create_backup(&data, &snap).unwrap();
    fs::remove_dir_all(data).unwrap();
    check_recovery(&s, &snap);
}

#[cfg(unix)]
#[test]
fn retention_under_symlinked_data_directory_uses_verified_local_entry() {
    let s = Scratch::new();
    let data = s.0.join("data");
    let alias = s.0.join("alias");
    let snap = s.0.join("snapshot");
    fs::create_dir(&data).unwrap();
    std::os::unix::fs::symlink(&data, &alias).unwrap();
    // The engine refuses opening a symlink as a data directory. Exercise the
    // offline backup API with the noncanonical name retained by an older writer.
    let raw = retention(&s.open(&data));
    let mut tm = TierManager::open(&data).unwrap();
    let alias_tape = alias.join(Path::new(&raw).strip_prefix(&data).unwrap());
    tm.records.values_mut().next().unwrap().tape_path =
        Some(alias_tape.to_string_lossy().into_owned());
    tm.save().unwrap();
    create_backup(&alias, &snap).unwrap();
    fs::remove_file(alias).unwrap();
    fs::remove_dir_all(data).unwrap();
    check_recovery(&s, &snap);
}

#[test]
fn legacy_archive_label_with_missing_tape_does_not_publish_a_snapshot() {
    let s = Scratch::new();
    let data = s.0.join("data");
    let tape = s.0.join("copy.ttape");
    let db = s.open(&data);
    insert(&db, "live");
    db.archive_to_tape(&tape, None, false).unwrap();
    drop(db);
    fs::remove_file(tape).unwrap();
    let mut tm = TierManager::open(&data).unwrap();
    let rec = tm.records.values_mut().next().unwrap();
    assert!(data.join("segments").join(&rec.file_name).is_file());
    assert_eq!(rec.tier, StorageTier::Hot);
    let hot_snapshot = s.0.join("hot-copy");
    create_backup(&data, &hot_snapshot).unwrap();
    verify_backup(&hot_snapshot).unwrap();
    let hot_restore = s.0.join("hot-restore");
    restore_backup(&hot_snapshot, &hot_restore).unwrap();
    assert_eq!(
        s.open(&hot_restore)
            .query("SELECT name FROM spans")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("live")
    );
    // Older releases also labelled non-offloaded copies ARCHIVE_TAPE. A live
    // segment is not proof that its contents match a missing archive.
    rec.tier = StorageTier::ArchiveTape;
    tm.save().unwrap();
    let snap = s.0.join("snapshot");
    let error = create_backup(&data, &snap).unwrap_err();
    assert!(error.to_string().contains("archived tape"), "{error}");
    assert!(!snap.join("BACKUP_MANIFEST.json").exists());
}

#[test]
fn legacy_retention_never_guesses_between_archives_or_uses_a_bare_filename() {
    let s = Scratch::new();
    let data = s.0.join("data");
    let snap = s.0.join("snapshot");
    let dest = s.0.join("target");
    let raw = retention(&s.open(&data));
    let filename = format!("retention_{NOW}.ttape");
    // With no source root, both data/tapes/x and tapes/x could match the raw path.
    fs::create_dir_all(data.join("data/tapes")).unwrap();
    fs::copy(&raw, data.join("data/tapes").join(&filename)).unwrap();
    fs::copy(&raw, data.join(&filename)).unwrap();
    create_backup(&data, &snap).unwrap();
    verify_backup(&snap).unwrap();
    fs::remove_dir_all(&data).unwrap();
    let manifest = snap.join("BACKUP_MANIFEST.json");
    let JsonValue::Object(mut old) = read_json(&manifest) else {
        unreachable!()
    };
    old.remove("archived_tapes");
    old.remove("source_dir");
    fs::create_dir(&dest).unwrap();
    let sentinel = dest.join("MANIFEST");
    fs::write(&sentinel, "live generation").unwrap();
    for reason in ["ambiguous archived tape", "unmapped archived tape"] {
        fs::write(
            &manifest,
            JsonValue::Object(old.clone()).to_canonical_string(),
        )
        .unwrap();
        for error in [
            verify_backup(&snap).unwrap_err(),
            restore_backup(&snap, &dest).unwrap_err(),
        ] {
            assert!(error.to_string().contains(reason), "{error}");
        }
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "live generation");
        // Leave both files on disk but drop them from the manifest. A listed
        // root-level file with the same basename is not a valid substitute.
        let Some(JsonValue::Array(files)) = old.get_mut("files") else {
            unreachable!()
        };
        files.retain(|f| !f.get("path").unwrap().as_str().unwrap().contains("tapes/"));
        let bytes: u64 = files
            .iter()
            .map(|f| f.get("size").unwrap().as_u64().unwrap())
            .sum();
        let n = files.len();
        old.insert("files_count".into(), JsonValue::Int(n as i64));
        old.insert("total_bytes".into(), JsonValue::Int(bytes as i64));
    }
}

#[test]
fn unreferenced_tapes_are_not_part_of_the_snapshot() {
    let s = Scratch::new();
    let data = s.0.join("source");
    let snap = s.0.join("snapshot");
    let raw = retention(&s.open(&data));
    let loose = Path::new("backups/standalone.ttape");
    fs::create_dir_all(data.join("backups")).unwrap();
    fs::copy(raw, data.join(loose)).unwrap();
    create_backup(&data, &snap).unwrap();
    assert!(!snap.join(loose).exists());
    check_recovery(&s, &snap);
}

#[test]
fn current_tape_mapping_cannot_fall_back_to_legacy_paths() {
    let s = Scratch::new();
    let data = s.0.join("source");
    let snap = s.0.join("snapshot");
    let dest = s.0.join("destination");
    let raw = retention(&s.open(&data));
    create_backup(&data, &snap).unwrap();
    verify_backup(&snap).unwrap();
    let manifest = snap.join("BACKUP_MANIFEST.json");
    let JsonValue::Object(mut object) = read_json(&manifest) else {
        unreachable!()
    };
    let Some(JsonValue::Object(map)) = object.get_mut("archived_tapes") else {
        unreachable!()
    };
    assert!(map.remove(&raw).is_some());
    fs::write(&manifest, JsonValue::Object(object).to_canonical_string()).unwrap();
    fs::create_dir(&dest).unwrap();
    // Use a recognized database marker so restore reaches inventory verification.
    let sentinel = dest.join("MANIFEST");
    fs::write(&sentinel, "unchanged").unwrap();
    for error in [
        verify_backup(&snap).unwrap_err(),
        restore_backup(&snap, &dest).unwrap_err(),
    ] {
        assert!(error.to_string().contains("unmapped archived tape"), "{error}");
    }
    assert_eq!(fs::read_to_string(sentinel).unwrap(), "unchanged");
}

#[test]
fn two_names_for_one_external_archive_share_one_captured_file() {
    let s = Scratch::new();
    let data = s.0.join("source");
    let snap = s.0.join("snapshot");
    let tape = s.0.join("shared.ttape");
    let alias = s.0.join(".").join("shared.ttape");
    let db = s.open(&data);
    insert(&db, "first");
    insert(&db, "second");
    db.archive_to_tape(&tape, None, true).unwrap();
    drop(db);
    let mut tm = TierManager::open(&data).unwrap();
    assert_eq!(tm.records.len(), 2);
    tm.records.values_mut().next_back().unwrap().tape_path = Some(alias.to_str().unwrap().into());
    tm.save().unwrap();
    create_backup(&data, &snap).unwrap();
    let manifest = read_json(&snap.join("BACKUP_MANIFEST.json"));
    let paths = manifest.get("archived_tapes").unwrap();
    let one = paths.get(tape.to_str().unwrap()).unwrap().as_str().unwrap();
    let two = paths.get(alias.to_str().unwrap()).unwrap().as_str().unwrap();
    assert_eq!(one, two);
    assert_eq!(fs::read_dir(snap.join("backups/archived_tapes")).unwrap().count(), 1);
    fs::remove_file(&tape).unwrap();
    verify_backup(&snap).unwrap();
    let restored = s.0.join("restored");
    restore_backup(&snap, &restored).unwrap();
    let db = s.open(&restored);
    db.restore_from_tape(restored.join(one)).unwrap();
    assert_eq!(
        db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_u64(),
        Some(2)
    );
}

fn assert_no_tmp_files(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.ends_with(".tmp"),
            "unexpected temporary file left behind: {}",
            path.display()
        );
        if entry.file_type().unwrap().is_dir() {
            assert_no_tmp_files(&path);
        }
    }
}

#[test]
fn long_copy_exports_backup_verify_and_restore() {
    let s = Scratch::new();
    let data = s.0.join("data");
    let snap = s.0.join("snapshot");
    let dest = s.0.join("restored");
    let name_244 = "a".repeat(244);
    let name_255 = "b".repeat(255);

    // Default settings (no copy_allowed_dir): COPY TO writes into <data_dir>/exports.
    let db = TrajectDb::open(DbConfig::new(&data)).unwrap();
    insert(&db, "exported");
    db.query(&format!("COPY spans TO '{name_244}'")).unwrap();
    db.query(&format!("COPY spans TO '{name_255}'")).unwrap();

    let expected_244 = fs::read(data.join("exports").join(&name_244)).unwrap();
    let expected_255 = fs::read(data.join("exports").join(&name_255)).unwrap();
    assert!(!expected_244.is_empty());
    assert!(!expected_255.is_empty());

    db.backup_to(&snap).unwrap();
    drop(db);

    verify_backup(&snap).unwrap();
    restore_backup(&snap, &dest).unwrap();

    assert_eq!(
        fs::read(dest.join("exports").join(&name_244)).unwrap(),
        expected_244
    );
    assert_eq!(
        fs::read(dest.join("exports").join(&name_255)).unwrap(),
        expected_255
    );
    assert_no_tmp_files(&s.0);
}

#[test]
fn long_offloaded_tapes_backup_verify_and_restore() {
    let s = Scratch::new();
    let data = s.0.join("data");
    let snap = s.0.join("snapshot");
    let dest = s.0.join("restored");
    let inside_name = "a".repeat(244);
    let outside_name_1 = "b".repeat(242);
    let outside_name_2 = "d".repeat(245);
    let inside_tape = data.join("backups").join(&inside_name);
    let outside_tape_1 = s.0.join(&outside_name_1);
    let outside_tape_2 = s.0.join(&outside_name_2);

    let db = s.open(&data);
    fs::create_dir_all(data.join("backups")).unwrap();

    insert(&db, "inside-244");
    db.archive_to_tape(&inside_tape, None, true).unwrap();

    insert(&db, "outside-242");
    db.archive_to_tape(&outside_tape_1, None, true).unwrap();

    insert(&db, "outside-245");
    db.archive_to_tape(&outside_tape_2, None, true).unwrap();

    assert_eq!(db.tier_records().unwrap().len(), 3);
    db.backup_to(&snap).unwrap();
    drop(db);

    let manifest = read_json(&snap.join("BACKUP_MANIFEST.json"));
    let mapped = manifest.get("archived_tapes").unwrap();
    assert_eq!(
        mapped
            .get(inside_tape.to_str().unwrap())
            .and_then(JsonValue::as_str),
        Some(format!("backups/{inside_name}").as_str())
    );
    assert_eq!(
        mapped
            .get(outside_tape_1.to_str().unwrap())
            .and_then(JsonValue::as_str),
        Some("backups/archived_tapes/0_archive.ttape")
    );
    assert_eq!(
        mapped
            .get(outside_tape_2.to_str().unwrap())
            .and_then(JsonValue::as_str),
        Some("backups/archived_tapes/1_archive.ttape")
    );

    fs::remove_file(&outside_tape_1).unwrap();
    fs::remove_file(&outside_tape_2).unwrap();
    verify_backup(&snap).unwrap();
    restore_backup(&snap, &dest).unwrap();
    assert_no_tmp_files(&s.0);

    let restored = s.open(&dest);
    assert_eq!(
        restored
            .query("SELECT count(*) FROM spans")
            .unwrap()
            .rows[0][0]
            .as_u64(),
        Some(0)
    );
    let records = restored.tier_records().unwrap();
    assert_eq!(records.len(), 3);
    for rec in records {
        let tape = rec.tape_path.expect("archived tape path recorded");
        assert!(
            Path::new(&tape).starts_with(&dest),
            "tape must resolve under restored dir: {tape}"
        );
        restored.restore_from_tape(&tape).unwrap();
    }
    let rows = restored
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows;
    let names: Vec<Option<&str>> = rows.iter().map(|r| r[0].as_str()).collect();
    assert_eq!(
        names,
        vec![Some("inside-244"), Some("outside-242"), Some("outside-245")]
    );
    drop(restored);
    assert_no_tmp_files(&s.0);
}

#[test]
fn outside_tape_241_letters_keeps_indexed_name() {
    let s = Scratch::new();
    let data = s.0.join("data");
    let snap = s.0.join("snapshot");
    let dest = s.0.join("restored");
    let name = "c".repeat(241);
    let outside_tape = s.0.join(&name);

    let db = s.open(&data);
    insert(&db, "outside-241");
    db.archive_to_tape(&outside_tape, None, true).unwrap();
    db.backup_to(&snap).unwrap();
    drop(db);

    let expected_rel = format!("backups/archived_tapes/0_{name}");
    let manifest = read_json(&snap.join("BACKUP_MANIFEST.json"));
    let mapped = manifest.get("archived_tapes").unwrap();
    assert_eq!(
        mapped
            .get(outside_tape.to_str().unwrap())
            .and_then(JsonValue::as_str),
        Some(expected_rel.as_str())
    );
    assert!(snap.join(&expected_rel).is_file());

    fs::remove_file(&outside_tape).unwrap();
    verify_backup(&snap).unwrap();
    restore_backup(&snap, &dest).unwrap();
    assert!(dest.join(&expected_rel).is_file());

    let restored = s.open(&dest);
    let restored_tape = restored.tier_records().unwrap()[0]
        .tape_path
        .clone()
        .unwrap();
    assert_eq!(Path::new(&restored_tape), dest.join(&expected_rel));
    restored.restore_from_tape(&restored_tape).unwrap();
    assert_eq!(
        restored
            .query("SELECT name FROM spans")
            .unwrap()
            .rows[0][0]
            .as_str(),
        Some("outside-241")
    );
    drop(restored);
    assert_no_tmp_files(&s.0);
}

fn assert_no_copy_staging_files(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let is_copy_staging = name.starts_with(".copy-") && name.ends_with(".restore.tmp");
        assert!(
            !is_copy_staging && name != "BACKUP_MANIFEST.json.tmp",
            "unexpected staging temporary file left behind: {}",
            path.display()
        );
        if entry.file_type().unwrap().is_dir() {
            assert_no_copy_staging_files(&path);
        }
    }
}

#[test]
fn in_tree_tape_named_copy_restore_tmp_beside_sibling_verifies_and_restores() {
    let s = Scratch::new();
    let data = s.0.join("data");
    let snap = s.0.join("snapshot");
    let dest = s.0.join("restored");
    let staging_named = data.join("backups").join(".copy.restore.tmp");
    let sibling = data.join("backups").join("sibling.ttape");

    let mut cfg = DbConfig::new(&data);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    fs::create_dir_all(data.join("backups")).unwrap();

    insert(&db, "staging-named");
    db.archive_to_tape(&staging_named, None, true).unwrap();

    insert(&db, "sibling");
    db.archive_to_tape(&sibling, None, true).unwrap();

    assert_eq!(db.tier_records().unwrap().len(), 2);
    db.backup_to(&snap).unwrap();
    drop(db);

    assert!(snap.join("backups/.copy.restore.tmp").is_file());
    assert!(snap.join("backups/sibling.ttape").is_file());
    assert_no_copy_staging_files(&snap);

    fs::remove_dir_all(&data).unwrap();
    verify_backup(&snap).unwrap();
    restore_backup(&snap, &dest).unwrap();
    assert_no_copy_staging_files(&dest);

    let mut restored_cfg = DbConfig::new(&dest);
    restored_cfg.auto_sketch_embeddings = false;
    let restored = TrajectDb::open(restored_cfg).unwrap();
    assert_eq!(
        restored
            .query("SELECT count(*) FROM spans")
            .unwrap()
            .rows[0][0]
            .as_u64(),
        Some(0)
    );
    let records = restored.tier_records().unwrap();
    assert_eq!(records.len(), 2);
    for rec in records {
        let tape = rec.tape_path.expect("archived tape path recorded");
        assert!(
            Path::new(&tape).starts_with(&dest),
            "tape must resolve under restored dir: {tape}"
        );
        restored.restore_from_tape(&tape).unwrap();
    }
    let rows = restored
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows;
    let names: Vec<Option<&str>> = rows.iter().map(|r| r[0].as_str()).collect();
    assert_eq!(names, vec![Some("sibling"), Some("staging-named")]);
}

fn post_migration(db: &TrajectDb, version: &str, statements: &[&str]) -> (u16, String, Vec<(String, String)>) {
    let mut payload = BTreeMap::new();
    payload.insert("version".into(), JsonValue::String(version.into()));
    payload.insert("name".into(), JsonValue::String(version.into()));
    payload.insert(
        "statements".into(),
        JsonValue::Array(
            statements
                .iter()
                .map(|s| JsonValue::String((*s).into()))
                .collect(),
        ),
    );
    let mut headers = HashMap::new();
    headers.insert("authorization".into(), "Bearer admin_backup_mig_key".into());
    headers.insert("content-type".into(), "application/json".into());
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/admin/migrations/record".into(),
        query: String::new(),
        headers,
        body: JsonValue::Object(payload).to_canonical_string().into_bytes(),
    };
    let resp = handle_request(db, &req);
    (
        resp.status,
        String::from_utf8_lossy(&resp.body).into_owned(),
        resp.extra_headers,
    )
}

#[test]
fn migration_backup_with_244_letter_export_respects_apply_level() {
    let mig_stmts = [
        "BACKUP TO 'b1'",
        "CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id",
    ];
    let name_244 = "a".repeat(244);

    // Level 2 (below LEVEL_BACKUP_STAGING_NAME): keeps v1.13.2 `<file>.restore.tmp` staging.
    // First attempt fails with an I/O error before creating `t`; second attempt fails with
    // "non-empty" because the aborted backup already populated `backups/b1`.
    {
        let s = Scratch::new();
        let data = s.0.join("data-l2");
        let mut cfg = DbConfig::new(&data);
        cfg.api_keys = vec!["admin_backup_mig_key".into()];
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        insert(&db, "exported");
        db.query(&format!("COPY spans TO '{name_244}'")).unwrap();

        let _l2 = ApplyLevelScope::enter(LEVEL_BACKUP_STAGING_NAME - 1);
        let (status1, body1, headers1) = post_migration(&db, "001_backup_t", &mig_stmts);
        assert_eq!(status1, 500, "first level-2 attempt must fail with I/O error: {body1}");
        assert!(
            body1.contains("I/O error"),
            "expected I/O error body on first level-2 attempt, got: {body1}"
        );
        assert!(
            headers1
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("X-TrajectDB-Error-Class") && v == "storage_io"),
            "expected io error class header, got: {headers1:?}"
        );
        assert!(
            db.query("SELECT count() FROM t").is_err(),
            "failed level-2 backup must stop before CREATE TABLE t"
        );
        assert!(!data.join("backups/b1/BACKUP_MANIFEST.json").exists());

        let (status2, body2, _) = post_migration(&db, "001_backup_t", &mig_stmts);
        assert_eq!(status2, 400, "second level-2 attempt must fail as non-empty: {body2}");
        assert!(
            body2.contains("non-empty"),
            "expected non-empty error on second level-2 attempt, got: {body2}"
        );
        assert!(
            db.query("SELECT count() FROM t").is_err(),
            "second failed level-2 backup must still not create table t"
        );
    }

    // Level 3 and direct (unscoped) migrations both go through cleanly.
    for scoped in [true, false] {
        let s = Scratch::new();
        let data = s.0.join(if scoped { "data-l3" } else { "data-direct" });
        let mut cfg = DbConfig::new(&data);
        cfg.api_keys = vec!["admin_backup_mig_key".into()];
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        insert(&db, "exported");
        db.query(&format!("COPY spans TO '{name_244}'")).unwrap();

        let _guard = scoped.then(|| ApplyLevelScope::enter(LEVEL_BACKUP_STAGING_NAME));
        let (status, body, _) = post_migration(&db, "001_backup_t", &mig_stmts);
        assert_eq!(status, 200, "level-3/direct migration must succeed (scoped={scoped}): {body}");
        assert_eq!(
            db.query("SELECT count() FROM t").unwrap().rows[0][0],
            JsonValue::Int(0)
        );
        let b1 = data.join("backups/b1");
        verify_backup(&b1).unwrap();
        assert_no_tmp_files(&b1);
    }

    // Outside >241-byte tape name capping is also gated by LEVEL_BACKUP_STAGING_NAME.
    {
        let s = Scratch::new();
        let data = s.0.join("data-tape-level");
        let outside_tape = s.0.join("b".repeat(242));
        let db = s.open(&data);
        insert(&db, "outside-242");
        db.archive_to_tape(&outside_tape, None, true).unwrap();

        {
            let _l2 = ApplyLevelScope::enter(LEVEL_BACKUP_STAGING_NAME - 1);
            let err = db.backup_to(s.0.join("snap-l2")).unwrap_err();
            assert!(
                matches!(err, DbError::Io(_)),
                "level 2 must keep uncapped outside tape name and fail with Io, got: {err}"
            );
        }
        {
            let _l3 = ApplyLevelScope::enter(LEVEL_BACKUP_STAGING_NAME);
            let snap_l3 = s.0.join("snap-l3");
            db.backup_to(&snap_l3).unwrap();
            let manifest = read_json(&snap_l3.join("BACKUP_MANIFEST.json"));
            assert_eq!(
                manifest
                    .get("archived_tapes")
                    .and_then(|m| m.get(outside_tape.to_str().unwrap()))
                    .and_then(JsonValue::as_str),
                Some("backups/archived_tapes/0_archive.ttape")
            );
            verify_backup(&snap_l3).unwrap();
        }
    }
}
