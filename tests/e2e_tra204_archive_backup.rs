//! Snapshot relocation for mixed-generation tapes and retention archives.
use std::fs;
use std::path::{Path, PathBuf};
use trajectdb::codec::json::{JsonValue, parse};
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
    let outside_name = "b".repeat(242);
    let inside_tape = data.join("backups").join(&inside_name);
    let outside_tape = s.0.join(&outside_name);

    let db = s.open(&data);
    fs::create_dir_all(data.join("backups")).unwrap();

    insert(&db, "inside-244");
    db.query(&format!(
        "ARCHIVE TO TAPE '{}' OFFLOAD",
        inside_tape.display()
    ))
    .unwrap();

    insert(&db, "outside-242");
    db.query(&format!(
        "ARCHIVE TO TAPE '{}' OFFLOAD",
        outside_tape.display()
    ))
    .unwrap();

    assert_eq!(db.tier_records().unwrap().len(), 2);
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
            .get(outside_tape.to_str().unwrap())
            .and_then(JsonValue::as_str),
        Some("backups/archived_tapes/0_archive.ttape")
    );

    fs::remove_file(&outside_tape).unwrap();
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
    assert_eq!(names, vec![Some("inside-244"), Some("outside-242")]);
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
    db.query(&format!(
        "ARCHIVE TO TAPE '{}' OFFLOAD",
        outside_tape.display()
    ))
    .unwrap();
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
