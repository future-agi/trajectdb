use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::storage::custom_tables::{
    CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema, CustomTableStore,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra40_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_schema(name: &str) -> CustomTableSchema {
    CustomTableSchema::new(
        name,
        vec![CustomColDef::new("id", CustomColType::UInt64)],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    )
}

fn row_id(id: i64) -> BTreeMap<String, JsonValue> {
    let mut m = BTreeMap::new();
    m.insert("id".into(), JsonValue::Int(id));
    m
}

/// Walk WAL frames starting at byte 8 (`CTWL` header), returning `(frame_offset, payload_len)`
/// for each frame.
fn parse_wal_frame_offsets(wal_bytes: &[u8]) -> Vec<(usize, usize)> {
    assert!(wal_bytes.len() >= 8 && &wal_bytes[0..4] == b"CTWL");
    let mut frames = Vec::new();
    let mut pos = 8usize;
    while pos + 9 <= wal_bytes.len() {
        let len = u32::from_le_bytes([
            wal_bytes[pos + 1],
            wal_bytes[pos + 2],
            wal_bytes[pos + 3],
            wal_bytes[pos + 4],
        ]) as usize;
        assert!(pos + 9 + len <= wal_bytes.len(), "malformed fixture WAL");
        frames.push((pos, len));
        pos += 9 + len;
    }
    assert_eq!(pos, wal_bytes.len());
    frames
}

fn has_corrupt_quarantine(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|s| s.contains(".corrupt."))
        {
            return true;
        }
        if p.is_dir() && has_corrupt_quarantine(&p) {
            return true;
        }
    }
    false
}

#[test]
fn test_tra40_clean_dir_positive_control_opens_ok() {
    let dir = TempDir::new("clean_ctl");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query("CREATE TABLE t (id UInt64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO t VALUES (1), (2), (3)").unwrap();
    }
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).expect("clean dir must open Ok");
    let cnt = db2.query("SELECT COUNT(*) FROM t").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, 3);
}

/// Fresh store with table `t` holding 5 rows written as 5 separate WAL frames. Returns the dir,
/// the `t.wal` path, the clean WAL bytes and the `(offset, payload_len)` of each frame.
fn five_frame_wal_fixture(tag: &str) -> (TempDir, PathBuf, Vec<u8>, Vec<(usize, usize)>) {
    let dir = TempDir::new(tag);
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        store.create_table(make_schema("t"), false).unwrap();
        for n in 1..=5 {
            store.insert_rows("t", vec![row_id(n)]).unwrap();
        }
        std::mem::forget(store);
    }

    let wal_path = dir.0.join("custom_tables").join("t.wal");
    let orig_bytes = fs::read(&wal_path).unwrap();
    let frames = parse_wal_frame_offsets(&orig_bytes);
    assert_eq!(frames.len(), 5, "expected 5 separate WAL frames");
    (dir, wal_path, orig_bytes, frames)
}

/// Case (a), first half: a payload bit flip in frame 2 of 5. Runs on its own fixture so it is
/// checked even when the length-overrun half fails.
#[test]
fn test_tra40_case_a_midfile_wal_bitflip_fails_closed() {
    // Mid-file payload CRC32C bit flip
    let (dir, wal_path, orig_bytes, frames) = five_frame_wal_fixture("case_a_crc");

    let mut bytes = orig_bytes;
    let (f2_off, f2_len) = frames[1];
    assert!(f2_len > 0);
    bytes[f2_off + 9 + (f2_len / 2)] ^= 0x01;
    fs::write(&wal_path, &bytes).unwrap();

    let err = match CustomTableStore::open(&dir.0) {
        Ok(_) => panic!("mid-file WAL bit flip must fail closed on open"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("CRC32C") || err.to_string().contains("corrupt"),
        "expected specific CRC32C corruption error, got: {err}"
    );
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        bytes,
        "t.wal must remain byte-identical after mid-file corruption error"
    );
    assert!(!has_corrupt_quarantine(&dir.0.join("custom_tables")));

    let db_err = match TrajectDb::open(DbConfig::new(&dir.0)) {
        Ok(_) => panic!("TrajectDb::open must fail closed on mid-file custom-table WAL corruption"),
        Err(e) => e,
    };
    assert!(
        db_err.to_string().contains("CRC32C") || db_err.to_string().contains("corrupt"),
        "unexpected TrajectDb::open error: {db_err}"
    );
    assert_eq!(fs::read(&wal_path).unwrap(), bytes);
}

/// Case (a), second half: a length overrun in frame 2 of 5, on its own fixture so it is checked
/// even when the bit-flip half fails.
#[test]
fn test_tra40_case_a_midfile_wal_length_overrun_fails_closed() {
    let (dir, wal_path, orig_bytes, frames) = five_frame_wal_fixture("case_a_len");
    let (f2_off, _) = frames[1];

    // Mid-file length overrun (XOR 0x01 at frame-2 offset+3, turning len into ~65 KiB past EOF
    // while CRC-valid frames 3..5 follow!) -> MUST fail closed and leave t.wal untouched!
    let mut len_flip = orig_bytes;
    len_flip[f2_off + 3] ^= 0x01;
    fs::write(&wal_path, &len_flip).unwrap();

    let len_err = match CustomTableStore::open(&dir.0) {
        Ok(_) => panic!("mid-file WAL length overrun with valid following frames must fail closed (never truncate frames 2..5)"),
        Err(e) => e,
    };
    assert!(
        len_err.to_string().contains("frame length") || len_err.to_string().contains("corrupt"),
        "expected frame length corruption error, got: {len_err}"
    );
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        len_flip,
        "t.wal must remain byte-identical after mid-file length overrun"
    );
}

#[test]
fn test_tra40_case_b_invalid_wal_opcode_fails_closed_no_quarantine() {
    let dir = TempDir::new("case_b");
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        store.create_table(make_schema("t"), false).unwrap();
        for n in 1..=5 {
            store.insert_rows("t", vec![row_id(n)]).unwrap();
        }
        std::mem::forget(store);
    }

    let wal_path = dir.0.join("custom_tables").join("t.wal");
    let mut bytes = fs::read(&wal_path).unwrap();
    let frames = parse_wal_frame_offsets(&bytes);
    assert_eq!(frames.len(), 5);

    // Set frame 3's opcode byte (index 2) to 9; CRC covers payload only so CRC remains valid!
    let (f3_off, _) = frames[2];
    bytes[f3_off] = 9;
    fs::write(&wal_path, &bytes).unwrap();

    let err = match CustomTableStore::open(&dir.0) {
        Ok(_) => panic!("invalid WAL opcode must fail closed (not quarantine t.wal and return 0 rows)"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("opcode"),
        "expected opcode corruption error, got: {err}"
    );
    assert!(wal_path.exists(), "t.wal must not be renamed away");
    assert_eq!(fs::read(&wal_path).unwrap(), bytes);
    assert!(!has_corrupt_quarantine(&dir.0.join("custom_tables")));
}

/// Fresh store with table `t` holding 60 rows flushed into `.ctseg` segments. Returns the dir,
/// the table dir `custom_tables/t` and the path of `seg_000001.ctseg`.
fn flushed_segment_fixture(tag: &str) -> (TempDir, PathBuf, PathBuf) {
    let dir = TempDir::new(tag);
    {
        let store = CustomTableStore::open(&dir.0)
            .unwrap()
            .with_memtable_max_rows(20);
        store.create_table(make_schema("t"), false).unwrap();
        let batch: Vec<_> = (1..=60).map(row_id).collect();
        store.insert_rows("t", batch).unwrap();
        store.flush_table("t").unwrap();
        assert_eq!(store.scan_rows("t", false).unwrap().len(), 60);
    }

    let tbl_dir = dir.0.join("custom_tables").join("t");
    let seg1 = tbl_dir.join("seg_000001.ctseg");
    assert!(seg1.exists(), "expected flushed seg_000001.ctseg");
    (dir, tbl_dir, seg1)
}

/// Case (c), first half: `manifest.json = {}`. Runs on its own fixture so it is checked even
/// when the deleted-segment half fails.
#[test]
fn test_tra40_case_c_empty_manifest_fails_closed_without_orphan_sweep() {
    let (dir, tbl_dir, seg1) = flushed_segment_fixture("case_c_empty_manifest");
    let manifest_path = tbl_dir.join("manifest.json");

    // manifest.json = {} MUST fail closed and MUST NOT run orphan sweep to delete seg1!
    fs::write(&manifest_path, b"{}").unwrap();
    let empty_m_err = match CustomTableStore::open(&dir.0) {
        Ok(_) => panic!("manifest.json = {{}} must fail closed and never orphan-sweep segments"),
        Err(e) => e,
    };
    assert!(
        empty_m_err.to_string().contains("active_seg_ids"),
        "expected missing active_seg_ids error, got: {empty_m_err}"
    );
    assert!(
        seg1.exists(),
        "manifest.json = {{}} must NEVER trigger orphan sweep deleting seg_000001.ctseg!"
    );
}

/// Case (c), second half: a segment listed in an intact manifest is deleted. Runs on its own
/// fixture, with the manifest never touched, so it is checked even when the empty-manifest half
/// fails.
#[test]
fn test_tra40_case_c_deleted_manifest_segment_fails_closed() {
    let (dir, _tbl_dir, seg1) = flushed_segment_fixture("case_c_deleted_seg");

    // Delete seg1 while manifest.json still lists it -> missing segment MUST fail closed!
    fs::remove_file(&seg1).unwrap();

    let err = match CustomTableStore::open(&dir.0) {
        Ok(_) => panic!("missing manifest-listed segment must fail closed"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("missing segment"),
        "expected missing segment error, got: {err}"
    );
    let db_err = match TrajectDb::open(DbConfig::new(&dir.0)) {
        Ok(_) => panic!("TrajectDb::open must fail closed on missing custom-table segment"),
        Err(e) => e,
    };
    assert!(
        db_err.to_string().contains("missing segment"),
        "unexpected TrajectDb::open error: {db_err}"
    );
}

#[cfg(unix)]
#[test]
fn test_tra40_case_d_chmod_000_segment_and_table_dir_fail_closed_and_recover_after_restore() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("case_d");
    {
        let store = CustomTableStore::open(&dir.0)
            .unwrap()
            .with_memtable_max_rows(20);
        store.create_table(make_schema("t"), false).unwrap();
        let batch: Vec<_> = (1..=60).map(row_id).collect();
        store.insert_rows("t", batch).unwrap();
        store.flush_table("t").unwrap();
    }

    struct RestorePerm(PathBuf, u32);
    impl Drop for RestorePerm {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
        }
    }

    let tbl_dir = dir.0.join("custom_tables").join("t");
    let seg1 = tbl_dir.join("seg_000001.ctseg");
    assert!(seg1.exists());
    let orig_seg_mode = fs::metadata(&seg1).unwrap().permissions().mode();
    fs::set_permissions(&seg1, fs::Permissions::from_mode(0o000)).unwrap();

    // Detect uid 0 (root ignores chmod 000) explicitly so it never silently passes as a no-op!
    if fs::File::open(&seg1).is_ok() {
        let _ = fs::set_permissions(&seg1, fs::Permissions::from_mode(orig_seg_mode));
        eprintln!("SKIPPED test_tra40_case_d: running as root (uid 0 ignores chmod 000)");
        return;
    }

    // 1. chmod 000 on seg_000001.ctseg -> fail closed, no quarantine
    {
        let _guard = RestorePerm(seg1.clone(), orig_seg_mode);
        let err = match CustomTableStore::open(&dir.0) {
            Ok(_) => panic!("unreadable chmod 000 segment (DbError::Io) must fail closed"),
            Err(e) => e,
        };
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("permission denied") || msg.contains("i/o"),
            "expected permission denied error on chmod 000 segment, got: {err}"
        );
        assert!(seg1.exists(), "DbError::Io must NEVER quarantine/rename the segment file");
        assert!(!has_corrupt_quarantine(&dir.0.join("custom_tables")));
    }

    // 2. chmod 000 on custom_tables/t/ directory -> fail closed (never open with 0 rows!)
    let orig_dir_mode = fs::metadata(&tbl_dir).unwrap().permissions().mode();
    {
        fs::set_permissions(&tbl_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let _dir_guard = RestorePerm(tbl_dir.clone(), orig_dir_mode);
        let err = match CustomTableStore::open(&dir.0) {
            Ok(_) => panic!("chmod 000 on custom_tables/t/ must fail closed, never open with 0 segment rows"),
            Err(e) => e,
        };
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("permission denied") || msg.contains("i/o"),
            "expected permission denied error on chmod 000 table dir, got: {err}"
        );
    }

    // 3. After restoring permissions, reopening MUST recover all 60 rows!
    let reopened = CustomTableStore::open(&dir.0).unwrap();
    assert_eq!(reopened.scan_rows("t", false).unwrap().len(), 60);
}

#[test]
fn test_tra40_case_e_corrupt_catalog_and_bad_entry_protect_data() {
    let dir = TempDir::new("case_e");
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        store.create_table(make_schema("t"), false).unwrap();
        store.insert_rows("t", vec![row_id(1), row_id(2)]).unwrap();
    }

    let cat_path = dir.0.join("custom_tables").join("catalog.json");
    let wal_path = dir.0.join("custom_tables").join("t.wal");
    let orig_cat = fs::read_to_string(&cat_path).unwrap();
    let orig_wal = fs::read(&wal_path).unwrap();

    // 1. Malformed JSON in catalog.json -> fails closed, untouched
    fs::write(&cat_path, b"{corrupt").unwrap();
    let err = match CustomTableStore::open(&dir.0) {
        Ok(_) => panic!("corrupt catalog.json must fail closed"),
        Err(e) => e,
    };
    assert!(
        err.to_string().to_ascii_lowercase().contains("json")
            || err.to_string().to_ascii_lowercase().contains("corrupt")
            || err.to_string().to_ascii_lowercase().contains("unexpected"),
        "expected JSON/corruption parse error on malformed catalog.json, got: {err}"
    );
    assert_eq!(fs::read(&cat_path).unwrap().as_slice(), b"{corrupt");
    assert!(!has_corrupt_quarantine(&dir.0.join("custom_tables")));
    assert!(TrajectDb::open(DbConfig::new(&dir.0)).is_err());

    // 2. Catalog missing `tables` key (`{}`) -> fails closed (never silently 0 tables!)
    fs::write(&cat_path, b"{}").unwrap();
    let no_tbl_err = match CustomTableStore::open(&dir.0) {
        Ok(_) => panic!("catalog.json missing 'tables' array must fail closed"),
        Err(e) => e,
    };
    assert!(
        no_tbl_err.to_string().contains("tables"),
        "expected missing 'tables' error, got: {no_tbl_err}"
    );

    // 3. Corrupt column type in catalog entry for `t`, then CREATE TABLE IF NOT EXISTS t ->
    //    MUST fail closed and NEVER wipe t.wal or custom_tables/t/!
    let bad_cat = orig_cat.replace("\"UInt64\"", "\"TotallyInvalidType\"");
    assert_ne!(bad_cat, orig_cat);
    fs::write(&cat_path, &bad_cat).unwrap();
    let store_unavail = CustomTableStore::open(&dir.0).unwrap();
    let create_err = store_unavail
        .create_table(make_schema("t"), true)
        .expect_err("CREATE TABLE IF NOT EXISTS for corrupt/unavailable catalog entry MUST fail closed");
    assert!(
        create_err.to_string().contains("unavailable") || create_err.to_string().contains("corrupt"),
        "expected unavailable/corrupt protection error, got: {create_err}"
    );
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        orig_wal,
        "t.wal must remain untouched when CREATE TABLE IF NOT EXISTS is blocked"
    );
}

#[test]
fn test_tra40_genuine_torn_tail_and_zero_tail_still_recover_committed_rows() {
    let dir = TempDir::new("torn_tail");
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        store.create_table(make_schema("t"), false).unwrap();
        for n in 1..=5 {
            store.insert_rows("t", vec![row_id(n)]).unwrap();
        }
        std::mem::forget(store);
    }

    let wal_path = dir.0.join("custom_tables").join("t.wal");
    let clean_len = fs::metadata(&wal_path).unwrap().len();

    // 1. Append an all-zero tail (preallocated tail crash) -> recovers all 5 rows cleanly!
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[0u8; 32]).unwrap();
        f.sync_data().unwrap();
    }
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        assert_eq!(store.scan_rows("t", false).unwrap().len(), 5);
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), clean_len);
    }

    // 2. Append a genuine torn incomplete trailing frame -> truncates only the torn tail!
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[1u8, 0x40, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02])
            .unwrap();
        f.sync_data().unwrap();
    }
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        assert_eq!(store.scan_rows("t", false).unwrap().len(), 5);
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), clean_len);
    }
}

#[test]
fn test_tra40_corrupt_length_landing_exactly_at_eof_preserves_later_frames() {
    let dir = TempDir::new("exact_eof_len");
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        store.create_table(make_schema("t"), false).unwrap();
        for n in 1..=5 {
            store.insert_rows("t", vec![row_id(n)]).unwrap();
        }
        std::mem::forget(store);
    }

    let wal_path = dir.0.join("custom_tables").join("t.wal");
    let mut raw = fs::read(&wal_path).unwrap();
    let frame2_off = parse_wal_frame_offsets(&raw)[1].0;
    let exact_eof_payload_len = (raw.len() - frame2_off - 9) as u32;
    raw[frame2_off + 1..frame2_off + 5].copy_from_slice(&exact_eof_payload_len.to_le_bytes());
    fs::write(&wal_path, &raw).unwrap();
    let corrupted_bytes = fs::read(&wal_path).unwrap();

    let err = match CustomTableStore::open(&dir.0) {
        Ok(_) => panic!("corrupt frame-2 length landing exactly at EOF must refuse truncation"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("CRC32C") || err.to_string().contains("corrupt"),
        "expected corruption error, got: {err}"
    );
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        corrupted_bytes,
        "t.wal must remain byte-identical when later valid frames follow"
    );
}

#[test]
fn test_tra40_unavailable_table_blocks_queries_rename_export_and_import() {
    let dir = TempDir::new("unavail_guards");
    {
        let db = trajectdb::TrajectDb::open(trajectdb::DbConfig::new(&dir.0)).unwrap();
        db.query("CREATE TABLE t (id UInt64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO t VALUES (1)").unwrap();
        db.query("INSERT INTO t VALUES (2)").unwrap();
        db.query("CREATE TABLE x (id UInt64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO x VALUES (99)").unwrap();
    }

    // Corrupt only table `t`'s catalog entry (leaving `x` intact and `t.wal` on disk).
    let cat_path = dir.0.join("custom_tables").join("catalog.json");
    let wal_path = dir.0.join("custom_tables").join("t.wal");
    let orig_wal = fs::read(&wal_path).unwrap();
    let orig_cat = fs::read_to_string(&cat_path).unwrap();
    let parsed = trajectdb::codec::json::parse(&orig_cat).unwrap();
    let mut tables = parsed.get("tables").unwrap().as_array().unwrap().to_vec();
    let mut mutated = false;
    for entry in &mut tables {
        let is_t = entry
            .get("name")
            .and_then(|v| v.as_str())
            .or_else(|| {
                entry
                    .get("schema")
                    .and_then(|s| s.get("name"))
                    .and_then(|v| v.as_str())
            })
            == Some("t");
        if is_t {
            let s = entry.to_canonical_string();
            let bad = s.replace("\"UInt64\"", "\"TotallyInvalidType\"");
            assert_ne!(bad, s, "expected UInt64 in table t catalog entry: {s}");
            *entry = trajectdb::codec::json::parse(&bad).unwrap();
            mutated = true;
        }
    }
    assert!(mutated, "must have mutated table t's catalog entry: {orig_cat}");
    let mut root = parsed.as_object().unwrap().clone();
    root.insert("tables".into(), trajectdb::codec::json::JsonValue::Array(tables));
    fs::write(
        &cat_path,
        trajectdb::codec::json::JsonValue::Object(root).to_canonical_string(),
    )
    .unwrap();

    let db = trajectdb::TrajectDb::open(trajectdb::DbConfig::new(&dir.0)).unwrap();
    // The errors must name the table unavailable: a bare is_err() is also met by the generic
    // not-found path, which would not prove the guard ran.
    let sel_err = db
        .query("SELECT count() FROM t")
        .expect_err("SELECT on unavailable table must error");
    assert!(
        sel_err.to_string().contains("unavailable"),
        "expected the unavailable-table error from SELECT, got: {sel_err}"
    );
    let ins_err = db
        .query("INSERT INTO t VALUES (3)")
        .expect_err("INSERT into unavailable table must error");
    assert!(
        ins_err.to_string().contains("unavailable"),
        "expected the unavailable-table error from INSERT, got: {ins_err}"
    );
    // Control: names that never existed keep the generic not-found error.
    let missing_sel = db
        .query("SELECT count() FROM never_created_tra40")
        .expect_err("SELECT on a table that never existed must error");
    assert!(
        !missing_sel.to_string().contains("unavailable"),
        "a never-created table must not be reported unavailable, got: {missing_sel}"
    );
    let missing_ins = db
        .query("INSERT INTO never_created_tra40 VALUES (3)")
        .expect_err("INSERT into a table that never existed must error");
    assert!(
        !missing_ins.to_string().contains("unavailable"),
        "a never-created table must not be reported unavailable, got: {missing_ins}"
    );
    // The loaded sibling is unaffected.
    assert_eq!(
        db.query("SELECT count() FROM x").unwrap().rows[0][0].as_i64(),
        Some(1)
    );
    // On the replicated-apply path (Multi-Raft log entries and migration statements) the
    // unavailable table keeps the not-found error of an absent table, so a committed entry
    // fails the same way on every replica. The apply path writes nothing to t.wal.
    for sql in ["SELECT count() FROM t", "INSERT INTO t VALUES (3)"] {
        let apply_err = db
            .query_in_session_replicated_apply(sql, None, "tra40_apply")
            .expect_err("apply-path statement on an unavailable table must error");
        assert!(
            matches!(apply_err, trajectdb::error::DbError::NotFound(_)),
            "{sql}: expected the not-found error on the apply path, got: {apply_err}"
        );
        assert!(
            !apply_err.to_string().contains("unavailable"),
            "{sql}: the apply path must not report the table unavailable, got: {apply_err}"
        );
    }
    // Leaving the apply path restores the unavailable-table error.
    let sel_after = db
        .query("SELECT count() FROM t")
        .expect_err("SELECT on unavailable table must still error after an apply");
    assert!(
        sel_after.to_string().contains("unavailable"),
        "expected the unavailable-table error after the apply-path statements, got: {sel_after}"
    );
    let chk_err = db
        .query("CHECK TABLE t")
        .expect_err("CHECK TABLE on unavailable table must error");
    assert!(
        chk_err.to_string().contains("unavailable") || chk_err.to_string().contains("corrupt"),
        "expected unavailable error from CHECK TABLE, got: {chk_err}"
    );
    let ren_err = db
        .query("RENAME TABLE x TO t")
        .expect_err("RENAME TABLE onto unavailable table must be refused");
    assert!(
        ren_err.to_string().contains("unavailable"),
        "expected unavailable error from RENAME TABLE, got: {ren_err}"
    );
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        orig_wal,
        "t.wal must remain byte-identical after rejected RENAME TABLE"
    );
    let exp_err = db
        .custom_tables()
        .export_state_bytes()
        .expect_err("export_state_bytes must refuse while an unavailable table exists");
    assert!(
        exp_err.to_string().contains("unavailable"),
        "expected unavailable error from export_state_bytes, got: {exp_err}"
    );
    let imp_err = db
        .custom_tables()
        .import_state_bytes(br#"{"version":2,"tables":[]}"#)
        .expect_err("import_state_bytes must refuse while an unavailable table exists");
    assert!(
        imp_err.to_string().contains("unavailable"),
        "expected unavailable error from import_state_bytes, got: {imp_err}"
    );
    let stream_err = db
        .custom_tables()
        .stream_snapshot_chunks(64 * 1024, |_| Ok(()))
        .expect_err("stream_snapshot_chunks must refuse while an unavailable table exists");
    assert!(
        stream_err.to_string().contains("unavailable"),
        "expected unavailable error from stream_snapshot_chunks, got: {stream_err}"
    );
    let chunk_imp_err = db
        .custom_tables()
        .import_snapshot_chunk_bytes(br#"{"v":2,"reset":true,"schemas":[]}"#)
        .expect_err("import_snapshot_chunk_bytes must refuse while an unavailable table exists");
    assert!(
        chunk_imp_err.to_string().contains("unavailable"),
        "expected unavailable error from import_snapshot_chunk_bytes, got: {chunk_imp_err}"
    );
    assert_eq!(fs::read(&wal_path).unwrap(), orig_wal);
}

/// Name -> bytes of the regular files directly inside `dir`.
fn file_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_file() {
            out.insert(
                p.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read(&p).unwrap(),
            );
        }
    }
    out
}

/// The Multi-Raft snapshot path (`stream_snapshot_chunks` on the leader,
/// `import_snapshot_chunk_bytes` on the follower) must not run while a custom table is
/// unavailable. Unguarded, the leader leaves the table out of the reset header with no error
/// (followers then delete it), and a follower whose own entry is unavailable wipes the table's
/// files and re-persists the raw corrupt entry, so the table reopens unavailable and empty.
#[test]
fn test_tra40_unavailable_table_blocks_multi_raft_snapshot_export_and_install() {
    // Healthy source with table `t` (3 rows), used for the install half.
    let src_dir = TempDir::new("snap_src");
    let src = CustomTableStore::open(&src_dir.0).unwrap();
    src.create_table(make_schema("t"), false).unwrap();
    src.insert_rows("t", vec![row_id(7), row_id(8), row_id(9)])
        .unwrap();
    let mut good_chunks = Vec::new();
    src.stream_snapshot_chunks(64 * 1024, |c| {
        good_chunks.push(c);
        Ok(())
    })
    .unwrap();
    assert!(!good_chunks.is_empty());

    // Positive control: a healthy store installs that snapshot.
    let ok_dir = TempDir::new("snap_ok_dst");
    let ok_dst = CustomTableStore::open(&ok_dir.0).unwrap();
    for c in &good_chunks {
        ok_dst.import_snapshot_chunk_bytes(c.as_bytes()).unwrap();
    }
    assert_eq!(ok_dst.scan_rows("t", false).unwrap().len(), 3);
    ok_dst
        .ensure_no_unavailable_tables("positive control")
        .unwrap();

    // Node whose own catalog entry for `t` is corrupt; `t` holds a flushed segment plus WAL rows.
    let dir = TempDir::new("snap_unavail");
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        store.create_table(make_schema("t"), false).unwrap();
        store.insert_rows("t", vec![row_id(1), row_id(2)]).unwrap();
        store.flush_table("t").unwrap();
        store.insert_rows("t", vec![row_id(3)]).unwrap();
    }
    let ct_root = dir.0.join("custom_tables");
    let t_dir = ct_root.join("t");
    let cat_path = ct_root.join("catalog.json");
    let orig_cat = fs::read_to_string(&cat_path).unwrap();
    let bad_cat = orig_cat.replace("\"UInt64\"", "\"TotallyInvalidType\"");
    assert_ne!(bad_cat, orig_cat, "fixture: expected UInt64 in catalog.json: {orig_cat}");
    fs::write(&cat_path, &bad_cat).unwrap();

    let node = CustomTableStore::open(&dir.0).unwrap();
    assert!(
        node.ensure_no_unavailable_tables("fixture").is_err(),
        "fixture: table t must be held unavailable"
    );
    // A loaded sibling, so an unguarded export would emit a reset header listing only `x`.
    node.create_table(make_schema("x"), false).unwrap();
    node.insert_rows("x", vec![row_id(99)]).unwrap();
    assert!(t_dir.is_dir(), "fixture: custom_tables/t/ must exist");
    let root_before = file_bytes(&ct_root);
    let t_dir_before = file_bytes(&t_dir);
    assert!(
        root_before.contains_key("t.wal"),
        "fixture: t.wal must exist: {:?}",
        root_before.keys().collect::<Vec<_>>()
    );
    assert!(!t_dir_before.is_empty(), "fixture: t/ must hold the flushed segment");

    // 1. Leader side: refuse to build a snapshot that would silently omit `t`.
    let mut emitted = 0usize;
    let exp_err = node
        .stream_snapshot_chunks(64 * 1024, |_c| {
            emitted += 1;
            Ok(())
        })
        .expect_err("snapshot export must refuse while a custom table is unavailable");
    let exp_msg = exp_err.to_string();
    assert!(
        exp_msg.contains("unavailable") && exp_msg.ends_with(": t"),
        "expected unavailable error naming t, got: {exp_err}"
    );
    assert_eq!(emitted, 0, "no chunk may be emitted: the reset header would omit t");

    // 2. Follower side: refuse the reset chunk before any file is touched.
    let imp_err = node
        .import_snapshot_chunk_bytes(good_chunks[0].as_bytes())
        .expect_err("snapshot install must refuse while a local custom table is unavailable");
    assert!(
        imp_err.to_string().contains("unavailable"),
        "expected unavailable error from snapshot install, got: {imp_err}"
    );
    assert_eq!(file_bytes(&ct_root), root_before, "custom_tables/ files must be untouched");
    assert_eq!(file_bytes(&t_dir), t_dir_before, "custom_tables/t/ files must be untouched");
    assert_eq!(
        node.scan_rows("x", false).unwrap().len(),
        1,
        "the loaded sibling must survive the refused install"
    );
    drop(node);

    // 3. The corrupt entry is still the only `t` entry: `t` reopens blocked, not empty.
    let reopened = CustomTableStore::open(&dir.0).unwrap();
    assert!(reopened.ensure_no_unavailable_tables("reopen").is_err());
    assert_eq!(fs::read(ct_root.join("t.wal")).unwrap(), root_before["t.wal"]);
}
