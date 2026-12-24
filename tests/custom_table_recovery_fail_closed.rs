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
fn test_clean_dir_positive_control_opens_ok() {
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
fn test_case_a_midfile_wal_bitflip_fails_closed() {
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
fn test_case_a_midfile_wal_length_overrun_fails_closed() {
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
fn test_case_b_invalid_wal_opcode_fails_closed_no_quarantine() {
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
fn test_case_c_empty_manifest_fails_closed_without_orphan_sweep() {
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
fn test_case_c_deleted_manifest_segment_fails_closed() {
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
fn test_case_d_chmod_000_segment_and_table_dir_fail_closed_and_recover_after_restore() {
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
        // Panics under TDB_STRICT_SKIPS=1; otherwise prints one skip line.
        crate::require::require_or_skip(
            crate::require::Capability::NonRoot,
            "chmod 000 did not block reading the segment (running as root?), so the \
             chmod 000 fail-closed paths were not checked",
        );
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
fn test_case_e_corrupt_catalog_and_bad_entry_protect_data() {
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
fn test_genuine_torn_tail_and_zero_tail_still_recover_committed_rows() {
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
fn test_corrupt_length_landing_exactly_at_eof_preserves_later_frames() {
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
fn test_unavailable_table_blocks_queries_rename_export_and_import() {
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

/// A table whose directory is gone after rows were flushed into it, and whose WAL rows start
/// after those rows, is held unavailable at open instead of opening with only the WAL rows. Its
/// WAL is left byte-identical, `CREATE TABLE` onto it is refused, and creating the directory
/// empty (the documented way to accept the loss) opens it with the WAL rows.
#[test]
fn missing_table_directory_after_a_flush_holds_the_table_unavailable() {
    let dir = TempDir::new("missing_dir_wal");
    {
        let store = CustomTableStore::open(&dir.0)
            .unwrap()
            .with_memtable_max_rows(1_000);
        store.create_table(make_schema("t"), false).unwrap();
        store.create_table(make_schema("keep"), false).unwrap();
        let batch: Vec<_> = (1..=60).map(row_id).collect();
        store.insert_rows("t", batch).unwrap();
        store.flush_table("t").unwrap();
        store.insert_rows("t", vec![row_id(61)]).unwrap();
        store.insert_rows("keep", vec![row_id(1)]).unwrap();
        // No shutdown flush: row 61 stays in the WAL only.
        std::mem::forget(store);
    }
    let ct_root = dir.0.join("custom_tables");
    let t_dir = ct_root.join("t");
    assert!(t_dir.join("seg_000001.ctseg").exists(), "fixture: expected a flushed segment");
    fs::remove_dir_all(&t_dir).unwrap();
    let wal_before = fs::read(ct_root.join("t.wal")).unwrap();

    let store = CustomTableStore::open(&dir.0).unwrap();
    let held = store
        .ensure_no_unavailable_tables("check")
        .expect_err("a table whose flushed rows are gone must be held unavailable");
    assert!(held.to_string().ends_with(": t"), "{held}");
    let create_err = store
        .create_table(make_schema("t"), true)
        .expect_err("CREATE TABLE onto the held table must be refused");
    assert!(create_err.to_string().contains("unavailable"), "{create_err}");
    assert!(create_err.to_string().contains("is missing"), "{create_err}");
    assert_eq!(store.scan_rows("keep", false).unwrap().len(), 1, "siblings still open");
    drop(store);
    assert_eq!(fs::read(ct_root.join("t.wal")).unwrap(), wal_before);
    assert!(!t_dir.exists(), "the open must not recreate the directory");

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let sel_err = db
            .query("SELECT count() FROM t")
            .expect_err("SELECT must not return 0 or 1 rows for the held table");
        assert!(sel_err.to_string().contains("unavailable"), "{sel_err}");
        assert_eq!(
            db.query("SELECT count() FROM keep").unwrap().rows[0][0].as_i64(),
            Some(1)
        );
    }
    assert_eq!(fs::read(ct_root.join("t.wal")).unwrap(), wal_before);

    // Accepting the loss: an empty directory opens the table with the row in its WAL.
    fs::create_dir_all(&t_dir).unwrap();
    let store = CustomTableStore::open(&dir.0).unwrap();
    store.ensure_no_unavailable_tables("after resolve").unwrap();
    assert_eq!(store.scan_rows("t", false).unwrap().len(), 1);
}

/// The catalog entry written by a statement after a flush records the flushed sequence, so a
/// table whose directory is gone is held even when its WAL holds no row.
#[test]
fn missing_table_directory_after_ddl_holds_the_table_unavailable() {
    let dir = TempDir::new("missing_dir_ddl");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query("CREATE TABLE t (id UInt64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO t VALUES (1), (2), (3)").unwrap();
        // SQL `FLUSH` flushes span memtables only; a custom table's rows leave its WAL when the
        // table itself is flushed.
        db.custom_tables().flush_table("t").unwrap();
        db.query("ALTER TABLE t MODIFY COMMENT 'after flush'").unwrap();
    }
    let t_dir = dir.0.join("custom_tables").join("t");
    assert!(t_dir.is_dir(), "fixture: custom_tables/t/ must exist");
    assert!(t_dir.join("seg_000001.ctseg").exists(), "fixture: expected a flushed segment");
    fs::remove_dir_all(&t_dir).unwrap();

    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let sel_err = db
        .query("SELECT count() FROM t")
        .expect_err("SELECT must not return 0 rows for a table whose segments are gone");
    assert!(sel_err.to_string().contains("unavailable"), "{sel_err}");
    assert!(sel_err.to_string().contains("flushed through sequence"), "{sel_err}");
}

/// Controls: a table that was never flushed keeps every row in its WAL, so it opens with those
/// rows when its directory is missing (a file-based copy can drop an empty directory), and a
/// catalog entry with no files at all opens as an empty table.
#[test]
fn missing_directory_of_a_never_flushed_table_opens_with_its_wal_rows() {
    let dir = TempDir::new("missing_dir_ctl");
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        store.create_table(make_schema("w"), false).unwrap();
        store.create_table(make_schema("e"), false).unwrap();
        for n in 1..=3 {
            store.insert_rows("w", vec![row_id(n)]).unwrap();
        }
        std::mem::forget(store);
    }
    let ct_root = dir.0.join("custom_tables");
    fs::remove_dir_all(ct_root.join("w")).unwrap();
    fs::remove_dir_all(ct_root.join("e")).unwrap();
    fs::remove_file(ct_root.join("e.wal")).unwrap();

    let store = CustomTableStore::open(&dir.0).unwrap();
    store.ensure_no_unavailable_tables("control").unwrap();
    assert_eq!(store.scan_rows("w", false).unwrap().len(), 3);
    assert_eq!(store.scan_rows("e", false).unwrap().len(), 0);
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
fn test_unavailable_table_blocks_multi_raft_snapshot_export_and_install() {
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

/// CREATE TABLE, INSERT, then a flush and nothing else leaves the WAL empty, so only the catalog
/// can show that rows were flushed into the directory. The first flush records that, so when
/// the directory is lost the table is held unavailable instead of opening with 0 rows: after
/// `flush_table`, and after `flush_all` (clean shutdown, `SYSTEM FLUSH LOGS`).
#[test]
fn missing_table_directory_after_only_a_flush_holds_the_table_unavailable() {
    for mode in ["flush_table", "flush_all"] {
        let dir = TempDir::new(&format!("missing_dir_only_{mode}"));
        {
            let store = CustomTableStore::open(&dir.0).unwrap();
            store.create_table(make_schema("t"), false).unwrap();
            store
                .insert_rows("t", (1..=3).map(row_id).collect())
                .unwrap();
            if mode == "flush_all" {
                store.flush_all().unwrap();
            } else {
                store.flush_table("t").unwrap();
            }
        }
        let ct_root = dir.0.join("custom_tables");
        let t_dir = ct_root.join("t");
        assert!(
            fs::read_dir(&t_dir)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().ends_with(".ctseg")),
            "{mode}: fixture: expected a flushed segment"
        );
        fs::remove_dir_all(&t_dir).unwrap();

        let store = CustomTableStore::open(&dir.0).unwrap();
        let held = store
            .ensure_no_unavailable_tables("check")
            .expect_err("a flushed table whose directory is gone must be held unavailable");
        assert!(held.to_string().ends_with(": t"), "{mode}: {held}");
        let create_err = store
            .create_table(make_schema("t"), true)
            .expect_err("CREATE TABLE onto the held table must be refused");
        assert!(
            create_err.to_string().contains("flushed through sequence"),
            "{mode}: {create_err}"
        );
        drop(store);
        assert!(!t_dir.exists(), "{mode}: the open must not recreate the directory");

        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let sel_err = db
            .query("SELECT count() FROM t")
            .expect_err("SELECT must not return 0 rows for a table whose segments are gone");
        assert!(sel_err.to_string().contains("unavailable"), "{mode}: {sel_err}");
    }
}

/// Name -> bytes of the custom-table catalog files in `ct_root`: `catalog.json` and the
/// `tables-*.ddl` records written after its last checkpoint.
fn catalog_files(ct_root: &Path) -> BTreeMap<String, Vec<u8>> {
    file_bytes(ct_root)
        .into_iter()
        .filter(|(name, _)| {
            name == "catalog.json" || (name.starts_with("tables-") && name.ends_with(".ddl"))
        })
        .collect()
}

/// Put back exactly the catalog files in `saved`, removing any catalog record written since.
fn restore_catalog_files(ct_root: &Path, saved: &BTreeMap<String, Vec<u8>>) {
    for name in catalog_files(ct_root).keys() {
        if !saved.contains_key(name) {
            fs::remove_file(ct_root.join(name)).unwrap();
        }
    }
    for (name, bytes) in saved {
        fs::write(ct_root.join(name), bytes).unwrap();
    }
}

/// A flush whose catalog record is missing (a crash between the flush's manifest and that
/// record, or a flush by an earlier release that wrote no such record) leaves rows only in the
/// table directory, with an empty WAL and a catalog entry at sequence 1. The next open that
/// finds the directory writes the record from the manifest, so a later loss of the directory
/// holds the table unavailable instead of opening it with 0 rows.
#[test]
fn flush_missing_its_catalog_record_is_recorded_at_the_next_open() {
    let dir = TempDir::new("flush_record_at_open");
    let ct_root = dir.0.join("custom_tables");
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        store.create_table(make_schema("t"), false).unwrap();
        store
            .insert_rows("t", (1..=3).map(row_id).collect())
            .unwrap();
        let before_flush = catalog_files(&ct_root);
        assert!(
            before_flush.contains_key("catalog.json"),
            "fixture: CREATE TABLE must write catalog.json"
        );
        store.flush_table("t").unwrap();
        drop(store);
        // The catalog files as a flush without its catalog record leaves them.
        restore_catalog_files(&ct_root, &before_flush);
    }
    let t_dir = ct_root.join("t");
    assert!(
        fs::read_dir(&t_dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().ends_with(".ctseg")),
        "fixture: expected a flushed segment"
    );
    assert!(
        parse_wal_frame_offsets(&fs::read(ct_root.join("t.wal")).unwrap()).is_empty(),
        "fixture: the flush must leave t.wal without frames"
    );
    let restored = catalog_files(&ct_root);

    // Opening the store alone writes nothing: a read-only opener shares the directory.
    {
        let store = CustomTableStore::open(&dir.0).unwrap();
        store.ensure_no_unavailable_tables("store open").unwrap();
        assert_eq!(store.scan_rows("t", false).unwrap().len(), 3);
    }
    assert_eq!(catalog_files(&ct_root), restored, "a bare store open must not write the catalog");

    // The server open finds the directory: every row is there, and the flush is now recorded.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert_eq!(
            db.query("SELECT count() FROM t").unwrap().rows[0][0].as_i64(),
            Some(3)
        );
    }
    assert_ne!(
        catalog_files(&ct_root),
        restored,
        "the open must write a catalog record of the flush"
    );

    fs::remove_dir_all(&t_dir).unwrap();
    let store = CustomTableStore::open(&dir.0).unwrap();
    let held = store
        .ensure_no_unavailable_tables("check")
        .expect_err("a flushed table whose directory is gone must be held unavailable");
    assert!(held.to_string().ends_with(": t"), "{held}");
    let create_err = store
        .create_table(make_schema("t"), true)
        .expect_err("CREATE TABLE onto the held table must be refused");
    assert!(
        create_err.to_string().contains("flushed through sequence"),
        "{create_err}"
    );
    drop(store);
    assert!(!t_dir.exists(), "the open must not recreate the directory");

    // Control: a flush that wrote its catalog record is not recorded again at open.
    let ctl = TempDir::new("flush_record_at_open_ctl");
    let ctl_root = ctl.0.join("custom_tables");
    {
        let store = CustomTableStore::open(&ctl.0).unwrap();
        store.create_table(make_schema("t"), false).unwrap();
        store.insert_rows("t", vec![row_id(1)]).unwrap();
        store.flush_table("t").unwrap();
    }
    let after_flush = catalog_files(&ctl_root);
    for _ in 0..2 {
        let store = CustomTableStore::open(&ctl.0).unwrap();
        store.record_unrecorded_flushes();
        assert_eq!(store.scan_rows("t", false).unwrap().len(), 1);
        drop(store);
        assert_eq!(
            catalog_files(&ctl_root),
            after_flush,
            "a recorded flush must not be recorded again at open"
        );
    }
}

const SNAPSHOT_CHILD_SRC_ENV: &str = "TRAJECTDB_TEST_CT_SNAPSHOT_SRC";
const SNAPSHOT_CHILD_DST_ENV: &str = "TRAJECTDB_TEST_CT_SNAPSHOT_DST";

/// The Multi-Raft snapshot chunks of the store at `src`.
fn snapshot_chunks_of(src: &Path) -> Vec<String> {
    let store = CustomTableStore::open(src).unwrap();
    let mut chunks = Vec::new();
    store
        .stream_snapshot_chunks(64 * 1024, |c| {
            chunks.push(c);
            Ok(())
        })
        .unwrap();
    chunks
}

/// Child process of
/// [`snapshot_install_stopped_after_its_deletes_can_be_installed_again`]: installs the
/// snapshot of the source store into the destination with one crash point armed. Run directly
/// by the test harness, it does nothing.
#[test]
fn snapshot_install_crash_child() {
    let (Some(src), Some(dst)) = (
        std::env::var_os(SNAPSHOT_CHILD_SRC_ENV),
        std::env::var_os(SNAPSHOT_CHILD_DST_ENV),
    ) else {
        return;
    };
    let chunks = snapshot_chunks_of(Path::new(&src));
    let store = CustomTableStore::open(Path::new(&dst)).unwrap();
    for c in &chunks {
        store.import_snapshot_chunk_bytes(c.as_bytes()).unwrap();
    }
    panic!("the armed crash point was not reached");
}

/// A snapshot install deletes the old tables' files before it writes the new catalog. A crash
/// in between leaves the old catalog naming a flushed table whose directory is gone, so the
/// next open holds that table unavailable. The leader's snapshot replaces every table, so that
/// hold must not refuse the next install: it succeeds, clears the hold and survives a reopen.
#[test]
fn snapshot_install_stopped_after_its_deletes_can_be_installed_again() {
    let src = TempDir::new("snap_crash_src");
    {
        let store = CustomTableStore::open(&src.0).unwrap();
        store.create_table(make_schema("t"), false).unwrap();
        store
            .insert_rows("t", vec![row_id(7), row_id(8), row_id(9)])
            .unwrap();
    }
    let dst = TempDir::new("snap_crash_dst");
    {
        let store = CustomTableStore::open(&dst.0).unwrap();
        store.create_table(make_schema("old"), false).unwrap();
        store.insert_rows("old", vec![row_id(1), row_id(2)]).unwrap();
        store.flush_table("old").unwrap();
    }
    let ct_root = dst.0.join("custom_tables");
    assert!(ct_root.join("old").is_dir(), "fixture: custom_tables/old/ must exist");

    let point = "custom_tables_reset_after_deletes";
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::snapshot_install_crash_child"),
        None => "snapshot_install_crash_child".to_string(),
    };
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(SNAPSHOT_CHILD_SRC_ENV, &src.0)
        .env(SNAPSHOT_CHILD_DST_ENV, &dst.0)
        .env(trajectdb::fault_hooks::ABORT_AT_ENV, point)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(&format!("crash point '{point}' reached")),
        "the child must abort at '{point}'; status {:?}, stderr: {stderr}",
        out.status
    );
    assert!(!ct_root.join("old").exists(), "the child deleted old/ before the crash");
    assert!(!ct_root.join("old.wal").exists(), "the child deleted old.wal before the crash");

    let store = CustomTableStore::open(&dst.0).unwrap();
    let held = store
        .ensure_no_unavailable_tables("after crash")
        .expect_err("the old catalog names `old`, whose directory is gone");
    assert!(held.to_string().ends_with(": old"), "{held}");
    // The leader side still refuses to export a snapshot that would leave `old` out.
    assert!(store.stream_snapshot_chunks(64 * 1024, |_| Ok(())).is_err());

    store
        .ensure_snapshot_install_allowed("Multi-Raft snapshot install")
        .unwrap();
    for c in snapshot_chunks_of(&src.0) {
        store.import_snapshot_chunk_bytes(c.as_bytes()).unwrap();
    }
    store.ensure_no_unavailable_tables("after reinstall").unwrap();
    assert_eq!(store.scan_rows("t", false).unwrap().len(), 3);
    assert!(store.scan_rows("old", false).is_err(), "`old` is not in the snapshot");
    drop(store);

    let reopened = CustomTableStore::open(&dst.0).unwrap();
    reopened.ensure_no_unavailable_tables("reopen").unwrap();
    assert_eq!(reopened.scan_rows("t", false).unwrap().len(), 3);
}

/// `import_state_bytes` (the whole-state snapshot form) clears a hold that only guards a
/// missing directory, as the chunked install does, but still refuses, before touching any
/// file, while another table is held because its catalog entry is corrupt.
#[test]
fn whole_state_import_clears_only_missing_directory_holds() {
    let src = TempDir::new("state_src");
    let state = {
        let store = CustomTableStore::open(&src.0).unwrap();
        store.create_table(make_schema("t"), false).unwrap();
        store.insert_rows("t", vec![row_id(7), row_id(8)]).unwrap();
        store.export_state_bytes().unwrap()
    };

    // The files an install leaves when it stops after deleting the old table's files.
    let dst = TempDir::new("state_dst");
    {
        let store = CustomTableStore::open(&dst.0).unwrap();
        store.create_table(make_schema("old"), false).unwrap();
        store.insert_rows("old", vec![row_id(1)]).unwrap();
        store.flush_table("old").unwrap();
    }
    let ct_root = dst.0.join("custom_tables");
    fs::remove_dir_all(ct_root.join("old")).unwrap();
    fs::remove_file(ct_root.join("old.wal")).unwrap();

    let store = CustomTableStore::open(&dst.0).unwrap();
    assert!(store.ensure_no_unavailable_tables("fixture").is_err());
    store.import_state_bytes(&state).unwrap();
    store.ensure_no_unavailable_tables("after import").unwrap();
    assert_eq!(store.scan_rows("t", false).unwrap().len(), 2);
    drop(store);
    let reopened = CustomTableStore::open(&dst.0).unwrap();
    reopened.ensure_no_unavailable_tables("reopen").unwrap();
    assert_eq!(reopened.scan_rows("t", false).unwrap().len(), 2);
    drop(reopened);

    // A corrupt catalog entry is not cleared by an import: it refuses with every file untouched.
    let bad = TempDir::new("state_bad");
    {
        let store = CustomTableStore::open(&bad.0).unwrap();
        store.create_table(make_schema("c"), false).unwrap();
        store.insert_rows("c", vec![row_id(1)]).unwrap();
    }
    let bad_root = bad.0.join("custom_tables");
    let cat_path = bad_root.join("catalog.json");
    let orig_cat = fs::read_to_string(&cat_path).unwrap();
    let bad_cat = orig_cat.replace("\"UInt64\"", "\"TotallyInvalidType\"");
    assert_ne!(bad_cat, orig_cat, "fixture: expected UInt64 in catalog.json: {orig_cat}");
    fs::write(&cat_path, &bad_cat).unwrap();
    let node = CustomTableStore::open(&bad.0).unwrap();
    let before = file_bytes(&bad_root);
    let err = node
        .import_state_bytes(&state)
        .expect_err("a corrupt-entry hold must refuse the import");
    assert!(err.to_string().contains("unavailable"), "{err}");
    assert_eq!(file_bytes(&bad_root), before, "custom_tables/ files must be untouched");
    let chunk_err = node
        .import_snapshot_chunk_bytes(br#"{"v":2,"reset":true,"schemas":[]}"#)
        .expect_err("a corrupt-entry hold must refuse a reset chunk");
    assert!(chunk_err.to_string().contains("unavailable"), "{chunk_err}");
    assert_eq!(file_bytes(&bad_root), before, "custom_tables/ files must be untouched");
}
