//! Regression tests for backup/restore of offloaded tape archives, date/interval
//! arithmetic in SELECT and UPDATE, and pre-execution expression depth enforcement.

use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::backup::{create_backup, restore_backup, verify_backup};

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_reg_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&p).unwrap();
    // Restore rewrites tape paths under the canonical target, and admin paths
    // confined by copy_allowed_dir are canonical too (macOS /var -> /private/var).
    fs::canonicalize(p).unwrap()
}

#[test]
fn backup_and_restore_preserves_offloaded_tape_archives_inplace_and_cross_dir() {
    let g = DirGuard(temp_dir("tape_backup_restore"));
    let data_dir = g.0.join("db_primary");
    let backup_dir = g.0.join("external_snap");
    let fresh_dir = g.0.join("db_restored");
    let tape_file = data_dir.join("backups").join("offload.ttape");

    let tid = TraceId::new_random();
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        let batch: Vec<Span> = (0..120u64)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("offloaded_span_{i}"),
                start_ns: 1_700_000_000_000_000_000 + i,
                end_ns: 1_700_000_000_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
        fs::create_dir_all(data_dir.join("backups")).unwrap();
        db.query(&format!(
            "ARCHIVE TO TAPE '{}' OFFLOAD",
            tape_file.display()
        ))
        .unwrap();
        assert!(tape_file.is_file(), "offload tape file must exist");
    }

    // 1. Create and verify backup — must capture backups/offload.ttape and verify cleanly.
    let rep = create_backup(&data_dir, &backup_dir).unwrap();
    assert!(rep.files_copied >= 2);
    assert!(
        backup_dir.join("backups").join("offload.ttape").is_file(),
        "backup must include offloaded tape archive"
    );
    verify_backup(&backup_dir).unwrap();

    // 2. In-place restore over data_dir must preserve backups/offload.ttape after the in-volume install.
    restore_backup(&backup_dir, &data_dir).unwrap();
    assert!(
        tape_file.is_file(),
        "in-place restore must preserve backups/offload.ttape"
    );
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.query(&format!("RESTORE FROM TAPE '{}'", tape_file.display()))
            .unwrap();
        let qr = db.query("SELECT count(*) AS cnt FROM spans").unwrap();
        assert_eq!(qr.rows[0][0], JsonValue::Int(120));
    }

    // 3. Cross-directory restore after original data_dir is removed must rewrite TIER_MANIFEST
    //    tape_path and allow full span recovery from the restored tape.
    fs::remove_dir_all(&data_dir).unwrap();
    restore_backup(&backup_dir, &fresh_dir).unwrap();
    let fresh_tape = fresh_dir.join("backups").join("offload.ttape");
    assert!(fresh_tape.is_file(), "cross-dir restore must include tape");
    let tier_txt = fs::read_to_string(fresh_dir.join("TIER_MANIFEST.json")).unwrap();
    assert!(
        tier_txt.contains(&fresh_tape.to_string_lossy().to_string()),
        "restored TIER_MANIFEST.json must point tape_path at restored directory"
    );
    {
        let mut cfg = DbConfig::new(&fresh_dir);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.query(&format!("RESTORE FROM TAPE '{}'", fresh_tape.display()))
            .unwrap();
        let qr = db.query("SELECT count(*) AS cnt FROM spans").unwrap();
        assert_eq!(qr.rows[0][0], JsonValue::Int(120));
    }

    // 4. Removing the tape file from backup_dir must cause verify_backup to fail.
    fs::remove_file(backup_dir.join("backups").join("offload.ttape")).unwrap();
    assert!(
        verify_backup(&backup_dir).is_err(),
        "verify_backup must fail when offloaded tape file is missing"
    );
}

#[test]
fn date_interval_arithmetic_works_in_select_and_update() {
    let g = DirGuard(temp_dir("date_interval"));
    let mut cfg = DbConfig::new(&g.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE events (id Int64, d Date)").unwrap();
    db.query("INSERT INTO events (id, d) VALUES (1, DATE '2026-01-10')")
        .unwrap();

    let add_res = db
        .query("SELECT d + INTERVAL 1 DAY AS next_day, d - INTERVAL 2 DAY AS prev_day FROM events")
        .unwrap();
    assert_eq!(add_res.rows[0][0], JsonValue::String("2026-01-11".into()));
    assert_eq!(add_res.rows[0][1], JsonValue::String("2026-01-08".into()));

    db.query("UPDATE events SET d = d + INTERVAL 1 DAY WHERE id = 1")
        .unwrap();
    let after = db.query("SELECT d FROM events WHERE id = 1").unwrap();
    assert_eq!(after.rows[0][0], JsonValue::String("2026-01-11".into()));
}

#[test]
fn deeply_nested_expression_fails_query_instead_of_silently_deleting_rows() {
    let g = DirGuard(temp_dir("deep_expr_delete"));
    let mut cfg = DbConfig::new(&g.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE items (id Int64, val Int64)")
        .unwrap();
    db.query("INSERT INTO items (id, val) VALUES (1, 10), (2, 20), (3, 30)")
        .unwrap();

    // A 127-long additive chain inside 4 nested unary negations has AST depth 132,
    // over MAX_EVAL_DEPTH (128). The parser's binary-chain limit (nesting depth plus
    // chain length) can reject this form first, so only the failure is asserted.
    let mut inner = String::from("val");
    for _ in 0..127 {
        inner.push_str(" + 1");
    }
    let mut deep_expr = format!("({inner})");
    for _ in 0..4 {
        deep_expr = format!("-({deep_expr})");
    }
    let sql = format!("DELETE FROM items WHERE ({deep_expr}) IS NULL");
    let res = db.query(&sql);
    assert!(
        res.is_err(),
        "over-deep WHERE expression must fail with an explicit error, got: {res:?}"
    );
    let update = format!("UPDATE items SET val = ({deep_expr}) WHERE id = 2");
    let res = db.query(&update);
    assert!(
        res.is_err(),
        "over-deep SET expression must fail with an explicit error, got: {res:?}"
    );

    // Two stacked 70-long chains stay inside the parser's chain limit, yet the AST
    // is about 140 deep. The pre-execution depth check must reject DELETE and
    // UPDATE before any candidate row is evaluated or changed.
    let mut stacked = String::from("val");
    for _ in 0..70 {
        stacked.push_str(" + 1");
    }
    stacked = format!("({stacked})");
    for _ in 0..70 {
        stacked.push_str(" + 1");
    }
    let delete = format!("DELETE FROM items WHERE ({stacked}) IS NULL");
    let error = db
        .query(&delete)
        .expect_err("over-deep WHERE must fail before mutation");
    assert!(
        matches!(error, trajectdb::DbError::InvalidArgument(ref msg)
            if msg.contains("maximum evaluation depth")),
        "{error}"
    );
    let update = format!("UPDATE items SET val = ({stacked}) WHERE id = 2");
    let error = db
        .query(&update)
        .expect_err("over-deep SET must fail before mutation");
    assert!(
        matches!(error, trajectdb::DbError::InvalidArgument(ref msg)
            if msg.contains("maximum evaluation depth")),
        "{error}"
    );

    let current = db.query("SELECT val FROM items ORDER BY id").unwrap();
    assert_eq!(
        current.rows,
        vec![
            vec![JsonValue::Int(10)],
            vec![JsonValue::Int(20)],
            vec![JsonValue::Int(30)]
        ],
        "failed over-deep UPDATE must leave every value unchanged"
    );
    let count = db.query("SELECT count(*) AS cnt FROM items").unwrap();
    assert_eq!(
        count.rows[0][0],
        JsonValue::Int(3),
        "failed over-deep DELETE must leave all rows intact"
    );

    // The parser tracks each precedence level independently. Multiplications followed
    // by additions form one left-deep tree that reaches the evaluator's depth limit.
    let at_limit = format!("val{}{}", " * 1".repeat(64), " + 1".repeat(63));
    // Both the SELECT constant folder and the UPDATE evaluator must support 128 nodes.
    let projected = db
        .query(&format!("SELECT {at_limit} FROM items WHERE id = 1"))
        .unwrap();
    assert_eq!(projected.rows[0][0], JsonValue::Int(73));
    db.query(&format!("UPDATE items SET val = {at_limit} WHERE id = 1"))
        .unwrap();
    let updated = db.query("SELECT val FROM items WHERE id = 1").unwrap();
    assert_eq!(updated.rows[0][0], JsonValue::Int(73));
}

/// Ingest one span into `data` and offload it to `tape`. Admin paths are
/// confined to `root`, so tier records name the canonical tape path.
fn make_tape(root: &Path, data: &Path, tape: &Path, name: &str) {
    fs::create_dir_all(tape.parent().unwrap()).unwrap();
    let mut cfg = DbConfig::new(data);
    cfg.copy_allowed_dir = Some(root.to_path_buf());
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_000_000_001,
        ..Default::default()
    })
    .unwrap();
    db.flush().unwrap();
    db.archive_to_tape(tape, None, true).unwrap();
}

#[test]
fn external_archive_restores_after_source_removal() {
    let g = DirGuard(temp_dir("external_tape"));
    let src = g.0.join("one");
    let dst = g.0.join("restore");
    let snap = g.0.join("backup");
    let tape = g.0.join("external/items.ttape");
    make_tape(&g.0, &src, &tape, "first");
    // Exercise the live engine's snapshot pinning path.
    let mut cfg = DbConfig::new(&src);
    cfg.copy_allowed_dir = Some(g.0.clone());
    cfg.auto_sketch_embeddings = false;
    let live = TrajectDb::open(cfg).unwrap();
    live.backup_to(&snap).unwrap();
    drop(live);
    verify_backup(&snap).unwrap();
    // Neither the source directory nor the external archive survives.
    fs::remove_dir_all(&src).unwrap();
    fs::remove_file(&tape).unwrap();
    restore_backup(&snap, &dst).unwrap();
    let manifest = fs::read_to_string(dst.join("TIER_MANIFEST.json")).unwrap();
    let doc = trajectdb::codec::json::parse(&manifest).unwrap();
    let records = doc.get("records").unwrap().as_array().unwrap();
    let restored = records
        .iter()
        .find_map(|r| r.get("tape_path").and_then(JsonValue::as_str))
        .unwrap();
    let restored = Path::new(restored);
    assert!(
        restored.starts_with(&dst) && restored.is_file(),
        "missing relocated external tape {restored:?}"
    );
    let mut cfg = DbConfig::new(&dst);
    cfg.copy_allowed_dir = Some(g.0.clone());
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.restore_from_tape(restored).unwrap();
    let rows = db.query("SELECT name FROM spans").unwrap().rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0].as_str(), Some("first"));
}

#[test]
fn existing_local_tape_and_new_external_tape_do_not_collide() {
    let g = DirGuard(temp_dir("external_tape"));
    let src = g.0.join("current");
    let snap = g.0.join("snap");
    // A previous restore can leave a tape at this relative path.
    let previous = src.join("backups/archived_tapes/0_items.ttape");
    make_tape(&g.0, &src, &previous, "first");
    let extra = g.0.join("external/items.ttape");
    make_tape(&g.0, &src, &extra, "second");
    let older = fs::read(&previous).unwrap();
    let newer = fs::read(&extra).unwrap();
    assert_ne!(older, newer);
    let manifest = fs::read_to_string(src.join("TIER_MANIFEST.json")).unwrap();
    assert!(
        manifest.contains("external/items.ttape"),
        "expected external tape in tier manifest"
    );
    create_backup(&src, &snap).expect("backup generation");
    verify_backup(&snap).expect("a successful backup should verify");
    // The local tape keeps its name. The external one takes the next free slot.
    assert_eq!(
        fs::read(snap.join("backups/archived_tapes/1_items.ttape")).unwrap(),
        newer
    );
    assert_eq!(
        fs::read(snap.join("backups/archived_tapes/0_items.ttape")).unwrap(),
        older
    );
}

#[test]
fn backup_excludes_sibling_snapshots_and_reports_missing_archive() {
    let g = DirGuard(temp_dir("missing_tape"));
    let src = g.0.join("source");
    let tape = src.join("backups/live.ttape");
    make_tape(&g.0, &src, &tape, "fixture");
    let older = src.join("backups/yesterday");
    create_backup(&src, &older).unwrap();
    let second = src.join("backups/today");
    create_backup(&src, &second).unwrap();
    verify_backup(&second).unwrap();
    assert!(!second.join("backups/yesterday").exists());
    assert!(second.join("backups/live.ttape").is_file());
    // A referenced tape that is gone fails the backup before it is published.
    fs::remove_file(&tape).unwrap();
    let incomplete = g.0.join("incomplete");
    assert!(create_backup(&src, &incomplete).is_err());
    assert!(!incomplete.join("BACKUP_MANIFEST.json").exists());
    verify_backup(&older).unwrap();
}

#[test]
fn unlisted_tape_cannot_verify_or_replace_a_live_generation() {
    let g = DirGuard(temp_dir("incomplete_manifest"));
    let src = g.0.join("source");
    let backup = g.0.join("backup");
    let target = g.0.join("target");
    let tape = src.join("backups/live.ttape");
    make_tape(&g.0, &src, &tape, "fixture");
    create_backup(&src, &backup).unwrap();
    verify_backup(&backup).unwrap();
    // Model an older snapshot that omitted the referenced tape from its file list.
    let manifest = backup.join("BACKUP_MANIFEST.json");
    let mut doc = trajectdb::codec::json::parse(&fs::read_to_string(&manifest).unwrap()).unwrap();
    let JsonValue::Object(root) = &mut doc else {
        panic!("backup manifest is not a JSON object");
    };
    let Some(JsonValue::Array(files)) = root.get_mut("files") else {
        panic!("backup manifest has no files array");
    };
    files.retain(|file| file.get("path").and_then(JsonValue::as_str) != Some("backups/live.ttape"));
    let count = files.len();
    let size: u64 = files
        .iter()
        .map(|f| f.get("size").unwrap().as_u64().unwrap())
        .sum();
    root.insert("files_count".into(), JsonValue::Int(count as i64));
    root.insert("total_bytes".into(), JsonValue::Int(size as i64));
    fs::write(&manifest, doc.to_canonical_string()).unwrap();
    let error = verify_backup(&backup).unwrap_err();
    assert!(
        error.to_string().contains("missing archived tape"),
        "{error}"
    );
    // The previous generation stays in place when the backup cannot verify.
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("MANIFEST"), "previous generation").unwrap();
    assert!(restore_backup(&backup, &target).is_err());
    assert_eq!(
        fs::read_to_string(target.join("MANIFEST")).unwrap(),
        "previous generation"
    );
}
