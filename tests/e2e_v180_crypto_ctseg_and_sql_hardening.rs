//! Crypto Hardening (Area 1 + Area 3) — End-to-End Verification Suite
//!
//! Verifies all 12 security & cryptographic fixes across `custom_tables.rs`,
//! `executor.rs`, and `routes.rs`:
//! 1.  [P0-1]  `WAL_OP_INSERT_BATCH_SEALED_COLS` (`op=3`) plaintext downgrade & missing-field circumvention
//! 2.  [P0-2]  `TAE3` multi-cipher wrong-key WAL fails closed without quarantining `.wal`
//! 3.  [P0-3]  Whole-DB TDE `.ctseg` plaintext downgrade, V1 `.pgm` forgery & `seg_id` swap/replay
//! 4.  [P0-4]  Post-shred memtable purge (no resurrection on key recreate) & post-lock memtable block
//! 5.  [P1-1]  Crafted `.ctseg` directory `count = u32::MAX` rejected cleanly without OOM abort
//! 6.  [P1-2]  Whole-DB TDE metadata privacy (`catalog.json`, `manifest.json`, `.ctseg` dir) & wrong-key zone-map pruning oracle elimination
//! 7.  [P1-3]  `CHECK TABLE` passes after `ALTER TABLE ... DROP COLUMN` on `ENCRYPTED WITH KEY`
//! 8.  [P1-4]  Atomic `RENAME TABLE` on encrypted TDE table (exact AAD re-key, no data-loss window)
//! 9.  [P0-11] `CREATE TABLE IF NOT EXISTS <builtin> (... ENCRYPTED ...)` rejected
//! 10. [P1-11] SQL `FROM SECRET` uses memory-hard `derive_key_hardened_passphrase`
//! 11. [P1-10] `/api/v1/security/*` requires `is_superuser` (403 for non-superuser `can_admin`)
//! 12. [P0-10] HTTP `/api/v1/query` SIEM audit log AST-redacts all SQL secrets & prepared params

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{
    derive_key_from_secret, derive_key_hardened_passphrase, derive_key_with_salt, is_aead_envelope,
    CipherSuite, KeyRing,
};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::security::RoleDef;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::storage::custom_tables::{
    ColumnEncryption, CtColPred, CustomColDef, CustomColType, CustomFastAgg, CustomScanPredicate,
    CustomTableEngine, CustomTableSchema, CustomTableStore,
};
use trajectdb::storage::learned_index::PgmIndex;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "trajectdb_sec_ctseg_sql_{name}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn build_wal_frame(op: u8, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + 9 + payload.len());
    buf.extend_from_slice(b"CTWL");
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.push(op);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&crc32c(payload).to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn recompute_ctseg_crcs(data: &mut [u8]) {
    let dir_len = u32::from_le_bytes(data[56..60].try_into().unwrap()) as usize;
    let mut dir_crc_in = Vec::with_capacity(60 + dir_len);
    dir_crc_in.extend_from_slice(&data[0..60]);
    dir_crc_in.extend_from_slice(&data[64..64 + dir_len]);
    let new_dir_crc = crc32c(&dir_crc_in);
    data[60..64].copy_from_slice(&new_dir_crc.to_le_bytes());

    let footer_start = data.len() - 8;
    let new_file_crc = crc32c(&data[..footer_start]);
    data[footer_start..footer_start + 4].copy_from_slice(&new_file_crc.to_le_bytes());
}

#[derive(Debug, Clone)]
struct PlainDirEntry {
    col_id: u32,
    col_name: String,
    offset_pos: usize,
    comp_len_pos: usize,
    uncomp_len: u32,
    crc_pos: usize,
    block_crc32c: u32,
}

fn parse_plain_dir_entries(plain_dir: &[u8]) -> Vec<PlainDirEntry> {
    let count = u32::from_le_bytes(plain_dir[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let col_id = u32::from_le_bytes(plain_dir[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let name_len = u16::from_le_bytes(plain_dir[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let col_name = std::str::from_utf8(&plain_dir[pos..pos + name_len])
            .unwrap()
            .to_string();
        pos += name_len;
        let type_len = u16::from_le_bytes(plain_dir[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2 + type_len;
        pos += 4; // non_null_count
        let offset_pos = pos;
        pos += 8; // offset
        let comp_len_pos = pos;
        pos += 4; // comp_len
        let uncomp_len = u32::from_le_bytes(plain_dir[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let crc_pos = pos;
        let block_crc32c = u32::from_le_bytes(plain_dir[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let zm_tag = plain_dir[pos];
        pos += 1;
        match zm_tag {
            0 => {}
            1..=3 => pos += 16,
            4 => {
                let min_l =
                    u32::from_le_bytes(plain_dir[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + min_l;
                let max_l =
                    u32::from_le_bytes(plain_dir[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + max_l;
            }
            other => panic!("unexpected zm_tag {other}"),
        }
        out.push(PlainDirEntry {
            col_id,
            col_name,
            offset_pos,
            comp_len_pos,
            uncomp_len,
            crc_pos,
            block_crc32c,
        });
    }
    let tail = &plain_dir[pos..];
    if !tail.is_empty() {
        assert!(
            tail.len() >= 12 && &tail[0..4] == b"CTS1",
            "unexpected trailing bytes in decrypted directory"
        );
        let count = u16::from_le_bytes(tail[6..8].try_into().unwrap()) as usize;
        assert_eq!(tail.len(), 8 + count * 28 + 4, "CTS1 trailer exact length");
    }
    out
}

fn has_any_corrupt_quarantine(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.contains(".corrupt."))
        {
            return true;
        }
    }
    false
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    s.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        s.write_all(body).unwrap();
    }
    s.flush().unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, raw[split + 4..].to_vec())
}

// =============================================================================
// 1. [P0-1] WAL_OP_INSERT_BATCH_SEALED_COLS (op=3) Downgrade & Missing-Field Bypass
// =============================================================================

#[test]
fn wal_op3_downgrade_and_missing_named_field_rejected() {
    // 1A + 1B: Under Whole-DB TDE or DatabaseKey column, BOTH op=1 AND op=3 MUST fail closed!
    {
        let tmp = TempDir::new("p0_1_tde_wal");
        let master = derive_key_from_secret("p0-1-master-key-2026");
        let kr = KeyRing::new(1, master);
        kr.register_named_key("pii_k", derive_key_from_secret("p0-1-named-key"))
            .unwrap();

        let store = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
        let mut db_col = CustomColDef::new("secret_db", CustomColType::String);
        db_col.encryption = Some(ColumnEncryption::DatabaseKey);
        let mut named_col = CustomColDef::new("email", CustomColType::String);
        named_col.encryption = Some(ColumnEncryption::NamedKey("pii_k".into()));
        let schema = CustomTableSchema::new(
            "tde_wal_tbl",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                db_col,
                named_col,
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();
        drop(store);

        let wal_path = tmp.0.join("custom_tables").join("tde_wal_tbl.wal");
        let fake_payload = br#"[{"write_seq":1,"data":{"id":1,"secret_db":"INJECTED"}}]"#;

        // Forge op=3 (WAL_OP_INSERT_BATCH_SEALED_COLS) under Whole-DB TDE -> MUST reject!
        fs::write(&wal_path, build_wal_frame(3, fake_payload)).unwrap();
        let err_op3 = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone()));
        assert!(
            matches!(err_op3, Err(DbError::Corruption(_))),
            "op=3 WAL downgrade under TDE/DatabaseKey MUST fail with Corruption, got {:?}",
            err_op3.err()
        );
        assert!(wal_path.exists(), "op=3 failure MUST NOT quarantine .wal");
        assert!(!has_any_corrupt_quarantine(&tmp.0.join("custom_tables")));

        // Forge op=1 (WAL_OP_INSERT_BATCH) under Whole-DB TDE -> MUST reject!
        fs::write(&wal_path, build_wal_frame(1, fake_payload)).unwrap();
        let err_op1 = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone()));
        assert!(
            matches!(err_op1, Err(DbError::Corruption(_))),
            "op=1 plaintext WAL under TDE MUST fail with Corruption, got {:?}",
            err_op1.err()
        );
        assert!(wal_path.exists(), "op=1 failure MUST NOT quarantine .wal");
    }

    // 1C: Plain non-TDE table with NO NamedKey columns -> forged op=3 MUST be rejected!
    {
        let tmp = TempDir::new("p0_1_plain_op3");
        let store = CustomTableStore::open(&tmp.0).unwrap();
        let schema = CustomTableSchema::new(
            "plain_tbl",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("val", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();
        drop(store);

        let wal_path = tmp.0.join("custom_tables").join("plain_tbl.wal");
        let fake_payload = br#"[{"write_seq":1,"data":{"id":1,"val":"forged"}}]"#;
        fs::write(&wal_path, build_wal_frame(3, fake_payload)).unwrap();
        let err = CustomTableStore::open(&tmp.0);
        assert!(
            matches!(err, Err(DbError::Corruption(_))),
            "op=3 on table without NamedKey columns MUST fail with Corruption, got {:?}",
            err.err()
        );
        assert!(wal_path.exists());
    }

    // 1D: Non-TDE table with NamedKey columns: null/omitted NamedKey column IS sealed on write,
    //     and stripping a NamedKey field from a WAL frame is REJECTED on decode!
    {
        let tmp = TempDir::new("p0_1_named_strip");
        let kr = KeyRing::new_named_vault_only();
        kr.register_named_key("pii_k", derive_key_from_secret("p0-1-named-strip-key"))
            .unwrap();

        let store = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
        let mut email_col = CustomColDef::new("email", CustomColType::String);
        email_col.encryption = Some(ColumnEncryption::NamedKey("pii_k".into()));
        let mut note_col = CustomColDef::new(
            "note",
            CustomColType::Nullable(Box::new(CustomColType::String)),
        );
        note_col.encryption = Some(ColumnEncryption::NamedKey("pii_k".into()));
        let schema = CustomTableSchema::new(
            "named_wal_tbl",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                email_col,
                note_col,
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();

        let mut row1 = BTreeMap::new();
        row1.insert("id".into(), JsonValue::Int(7));
        row1.insert("email".into(), JsonValue::String("alice@secret.io".into()));
        // Intentionally omit `note` (nullable NamedKey column)!
        let mut row2 = BTreeMap::new();
        row2.insert("id".into(), JsonValue::Int(8));
        row2.insert("email".into(), JsonValue::String("bob@secret.io".into()));
        row2.insert("note".into(), JsonValue::String("confidential_note".into()));
        store.insert_rows("named_wal_tbl", vec![row1, row2]).unwrap();
        drop(store);

        let wal_path = tmp.0.join("custom_tables").join("named_wal_tbl.wal");
        let wal_bytes = fs::read(&wal_path).unwrap();
        assert_eq!(wal_bytes[8], 3, "expected WAL_OP_INSERT_BATCH_SEALED_COLS");
        let wal_payload = std::str::from_utf8(&wal_bytes[17..]).unwrap();
        assert!(
            !wal_payload.contains("alice@secret.io")
                && !wal_payload.contains("bob@secret.io")
                && !wal_payload.contains("confidential_note"),
            "WAL must not contain plaintext NamedKey values"
        );
        // Verify `"seq"` is emitted (matching StoredRow::from_json) and BOTH `email` AND omitted/null `note` have sealed envelopes!
        let parsed = trajectdb::codec::json::parse(wal_payload).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr[0].get("seq").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(arr[1].get("seq").and_then(|v| v.as_u64()), Some(2));
        let data_obj = arr[0].get("data").unwrap().as_object().unwrap();
        assert!(
            data_obj
                .get("email")
                .and_then(|v| v.get("__tae2_named"))
                .is_some(),
            "email must have sealed envelope"
        );
        assert!(
            data_obj
                .get("note")
                .and_then(|v| v.get("__tae2_named"))
                .is_some(),
            "omitted/null NamedKey column `note` MUST also have a sealed null envelope!"
        );

        // Clean replay recovers BOTH unflushed rows with exact write_seq & decrypted values!
        {
            let recovered = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
            let rows = recovered.scan_rows("named_wal_tbl", true).unwrap();
            assert_eq!(rows.len(), 2);
            assert_eq!(
                rows[0].get("email").and_then(|v| v.as_str()),
                Some("alice@secret.io")
            );
            assert_eq!(rows[0].get("note"), Some(&JsonValue::Null));
            assert_eq!(
                rows[1].get("email").and_then(|v| v.as_str()),
                Some("bob@secret.io")
            );
            assert_eq!(
                rows[1].get("note").and_then(|v| v.as_str()),
                Some("confidential_note")
            );
        }

        // Now strip `email` from the JSON row in the WAL frame (recomputing valid CRC32C)!
        let mut stripped_data = data_obj.clone();
        stripped_data.remove("email");
        let mut stripped_row = BTreeMap::new();
        stripped_row.insert("seq".into(), JsonValue::Int(1));
        stripped_row.insert("data".into(), JsonValue::Object(stripped_data));
        let stripped_payload = JsonValue::Array(vec![JsonValue::Object(stripped_row)])
            .to_canonical_string()
            .into_bytes();
        fs::write(&wal_path, build_wal_frame(3, &stripped_payload)).unwrap();

        let strip_err = CustomTableStore::open_with_keyring(&tmp.0, Some(kr));
        assert!(
            matches!(strip_err, Err(DbError::Corruption(_))),
            "stripping NamedKey field from op=3 WAL MUST fail closed with Corruption, got {:?}",
            strip_err.err()
        );
        assert!(
            wal_path.exists(),
            "stripped NamedKey WAL MUST NOT be quarantined!"
        );
    }
}

// =============================================================================
// 2. [P0-2] TAE3 Multi-Cipher Wrong-Key WAL Fails Closed Without Quarantine
// =============================================================================

#[test]
fn tae3_multi_cipher_wal_wrong_key_fails_closed_no_quarantine() {
    let suites = [
        ("xchacha", CipherSuite::XChaCha20Poly1305),
        ("cascade", CipherSuite::CascadeAes256GcmXChaCha20),
        ("siv", CipherSuite::SivXChaCha20Blake3),
        ("apple", CipherSuite::AppleDataProtectionHybrid),
    ];

    // Part A: Whole-DB TDE WAL across all 4 TAE3 multi-cipher suites
    for (tag, suite) in suites {
        let tmp = TempDir::new(&format!("p0_2_tde_{tag}"));
        let good_key = derive_key_from_secret(&format!("good-tde-{tag}"));
        let wrong_key = derive_key_from_secret(&format!("wrong-tde-{tag}"));
        let good_kr = KeyRing::new(1, good_key).with_cipher_suite(suite);
        let wrong_kr = KeyRing::new(1, wrong_key).with_cipher_suite(suite);

        let store = CustomTableStore::open_with_keyring(&tmp.0, Some(good_kr.clone())).unwrap();
        let schema = CustomTableSchema::new(
            "t_mc",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("secret", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(1));
        r.insert("secret".into(), JsonValue::String(format!("secret_{tag}")));
        store.insert_rows("t_mc", vec![r]).unwrap();
        drop(store);

        let wal_path = tmp.0.join("custom_tables").join("t_mc.wal");
        assert!(wal_path.exists());

        // Reopen with WRONG key -> MUST fail closed AND NEVER quarantine `.wal`!
        let err = CustomTableStore::open_with_keyring(&tmp.0, Some(wrong_kr));
        assert!(
            err.is_err(),
            "TAE3 suite {tag} wrong key MUST fail closed on open"
        );
        assert!(
            wal_path.exists(),
            "TAE3 suite {tag} wrong-key open MUST NOT quarantine .wal!"
        );
        assert!(
            !has_any_corrupt_quarantine(&tmp.0.join("custom_tables")),
            "TAE3 suite {tag} must produce ZERO .corrupt quarantine files!"
        );

        // Reopen with RIGHT key -> recovers row 100% intact!
        let recovered = CustomTableStore::open_with_keyring(&tmp.0, Some(good_kr)).unwrap();
        let rows = recovered.scan_rows("t_mc", true).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].get("secret").and_then(|v| v.as_str()),
            Some(format!("secret_{tag}").as_str())
        );
    }

    // Part B: Non-TDE per-column NamedKey WAL across XChaCha20 / SIV / Apple (no master key!)
    for (tag, suite) in suites {
        let tmp = TempDir::new(&format!("p0_2_named_{tag}"));
        let good_kr = KeyRing::new_named_vault_only();
        good_kr
            .register_named_key_with_cipher(
                "col_k",
                derive_key_from_secret(&format!("good-named-{tag}")),
                suite,
            )
            .unwrap();
        let wrong_kr = KeyRing::new_named_vault_only();
        wrong_kr
            .register_named_key_with_cipher(
                "col_k",
                derive_key_from_secret(&format!("wrong-named-{tag}")),
                suite,
            )
            .unwrap();

        let store = CustomTableStore::open_with_keyring(&tmp.0, Some(good_kr.clone())).unwrap();
        let mut c = CustomColDef::new("pii", CustomColType::String);
        c.encryption = Some(ColumnEncryption::NamedKey("col_k".into()));
        let schema = CustomTableSchema::new(
            "t_named_mc",
            vec![CustomColDef::new("id", CustomColType::Int64), c],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(99));
        r.insert("pii".into(), JsonValue::String(format!("pii_{tag}")));
        store.insert_rows("t_named_mc", vec![r]).unwrap();
        drop(store);

        let wal_path = tmp.0.join("custom_tables").join("t_named_mc.wal");
        assert!(
            CustomTableStore::open_with_keyring(&tmp.0, Some(wrong_kr)).is_err(),
            "TAE3 NamedKey suite {tag} wrong key MUST fail closed!"
        );
        assert!(
            wal_path.exists(),
            "TAE3 NamedKey suite {tag} MUST NOT quarantine .wal!"
        );
        assert!(!has_any_corrupt_quarantine(&tmp.0.join("custom_tables")));

        let ok = CustomTableStore::open_with_keyring(&tmp.0, Some(good_kr)).unwrap();
        let rows = ok.scan_rows("t_named_mc", true).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].get("pii").and_then(|v| v.as_str()),
            Some(format!("pii_{tag}").as_str())
        );
    }
}

// =============================================================================
// 3. [P0-3] .ctseg Plaintext Downgrade, V1 .pgm Forgery & seg_id Swap/Replay
// =============================================================================

#[test]
fn ctseg_plaintext_downgrade_pgm_v1_forgery_and_seg_id_swap() {
    let tmp = TempDir::new("p0_3_ctseg");
    let master = derive_key_from_secret("p0-3-master-key-2026");
    let kr = KeyRing::new(1, master);

    let store = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
    let schema = CustomTableSchema::new(
        "t_sec",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("val", CustomColType::Int64),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();

    // Insert 12,000 sorted rows directly to seg_000001.ctseg (> 64 KiB so selective path fires too!)
    let mut body = String::with_capacity(12_000 * 32);
    for i in 1..=12_000i64 {
        let _ = writeln!(body, "{{\"id\":{i},\"val\":{}}}", i * 10);
    }
    let n = store
        .insert_json_each_row_columnar("t_sec", body.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(n, 12_000);
    assert_eq!(store.table_pgm_indexed_segments("t_sec").unwrap(), 1);

    // Flush a second small segment seg_000002.ctseg for the seg_id swap test!
    let mut extra_row = BTreeMap::new();
    extra_row.insert("id".into(), JsonValue::Int(20_000));
    extra_row.insert("val".into(), JsonValue::Int(200_000));
    store.insert_rows("t_sec", vec![extra_row]).unwrap();
    store.flush_table("t_sec").unwrap();
    drop(store);

    let tbl_dir = tmp.0.join("custom_tables").join("t_sec");
    let seg1_path = tbl_dir.join("seg_000001.ctseg");
    let seg2_path = tbl_dir.join("seg_000002.ctseg");
    let pgm1_path = tbl_dir.join("seg_000001.pgm");
    let orig_seg1 = fs::read(&seg1_path).unwrap();
    let orig_seg2 = fs::read(&seg2_path).unwrap();
    let orig_pgm1 = fs::read(&pgm1_path).unwrap();

    // 3A. Plaintext block downgrade inside a Whole-DB TDE .ctseg -> MUST fail closed!
    {
        let dir_len = u32::from_le_bytes(orig_seg1[56..60].try_into().unwrap()) as usize;
        let mut plain_dir = kr
            .decrypt(b"ctseg:dir:t_sec:1", &orig_seg1[64..64 + dir_len])
            .unwrap();
        let entries = parse_plain_dir_entries(&plain_dir);
        let val_ent = entries.iter().find(|e| e.col_name == "val").unwrap();

        // Build a valid plaintext CTSEG_CODEC_RAW (codec = 2) block of the exact same `uncomp_len`
        let ulen = val_ent.uncomp_len as usize;
        let mut fake_raw_block = vec![0u8; 1 + ulen];
        fake_raw_block[0] = 2u8; // CTSEG_CODEC_RAW (unencrypted!)
        fake_raw_block[1] = 1u8; // COL_ENC_INT64
        let fake_crc = crc32c(&fake_raw_block);

        // Rebuild file with `fake_raw_block` appended at the end (before footer) and point `val` to it
        let old_data_end = orig_seg1.len() - 8;
        let new_offset = old_data_end as u64;
        plain_dir[val_ent.offset_pos..val_ent.offset_pos + 8]
            .copy_from_slice(&new_offset.to_le_bytes());
        plain_dir[val_ent.comp_len_pos..val_ent.comp_len_pos + 4]
            .copy_from_slice(&(fake_raw_block.len() as u32).to_le_bytes());
        plain_dir[val_ent.crc_pos..val_ent.crc_pos + 4].copy_from_slice(&fake_crc.to_le_bytes());

        let enc_dir = kr.encrypt(b"ctseg:dir:t_sec:1", &plain_dir).unwrap();
        assert_eq!(enc_dir.len(), dir_len);

        let mut downgraded = Vec::with_capacity(orig_seg1.len() + fake_raw_block.len());
        downgraded.extend_from_slice(&orig_seg1[..64]);
        downgraded.extend_from_slice(&enc_dir);
        downgraded.extend_from_slice(&orig_seg1[64 + dir_len..old_data_end]);
        downgraded.extend_from_slice(&fake_raw_block);
        downgraded.extend_from_slice(&[0u8; 4]);
        downgraded.extend_from_slice(b"CTSG");
        recompute_ctseg_crcs(&mut downgraded);
        fs::write(&seg1_path, &downgraded).unwrap();

        let s = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
        assert!(
            matches!(s.scan_rows("t_sec", true), Err(DbError::Corruption(_))),
            "plaintext .ctseg block downgrade under Whole-DB TDE MUST fail scan_rows!"
        );
        assert!(
            matches!(
                s.read_rows_filtered("t_sec", &[CtColPred::GteNum("id".into(), 1.0)], None, None),
                Err(DbError::Corruption(_))
            ),
            "plaintext .ctseg block downgrade under Whole-DB TDE MUST fail read_ctseg_raw_blocks_selective!"
        );
        fs::write(&seg1_path, &orig_seg1).unwrap();
    }

    // 3B. Forged plaintext V1 `.pgm` sidecar under Whole-DB TDE -> MUST be rejected!
    {
        let dir_len = u32::from_le_bytes(orig_seg1[56..60].try_into().unwrap()) as usize;
        let plain_dir = kr
            .decrypt(b"ctseg:dir:t_sec:1", &orig_seg1[64..64 + dir_len])
            .unwrap();
        let entries = parse_plain_dir_entries(&plain_dir);
        let id_ent = entries.iter().find(|e| e.col_name == "id").unwrap();

        let keys: Vec<i64> = (1..=12_000i64).collect();
        let pgm = PgmIndex::build(&keys, 32);
        let raw_pgm = pgm.to_bytes();

        // Build a valid-CRC plaintext V1 (`version = 1`) `.pgm` wrapper matching seg_id, row_count, col_id, block_crc!
        let mut forged_pgm = Vec::with_capacity(36 + raw_pgm.len() + 4);
        forged_pgm.extend_from_slice(b"CTPG");
        forged_pgm.extend_from_slice(&1u32.to_le_bytes()); // V1 plaintext!
        forged_pgm.extend_from_slice(&1u64.to_le_bytes()); // seg_id = 1
        forged_pgm.extend_from_slice(&12_000u64.to_le_bytes()); // row_count
        forged_pgm.extend_from_slice(&id_ent.col_id.to_le_bytes());
        forged_pgm.extend_from_slice(&id_ent.block_crc32c.to_le_bytes());
        forged_pgm.extend_from_slice(&(raw_pgm.len() as u32).to_le_bytes());
        forged_pgm.extend_from_slice(&raw_pgm);
        let crc = crc32c(&forged_pgm);
        forged_pgm.extend_from_slice(&crc.to_le_bytes());
        fs::write(&pgm1_path, &forged_pgm).unwrap();

        let s = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
        assert_eq!(
            s.table_pgm_indexed_segments("t_sec").unwrap(),
            0,
            "forged plaintext V1 .pgm sidecar MUST be rejected under active Whole-DB TDE!"
        );
        // Queries still work accurately without the forged sidecar
        assert_eq!(s.count_rows_fast("t_sec", true).unwrap(), Some(12_001));
        fs::write(&pgm1_path, &orig_pgm1).unwrap();
    }

    // 3C. `seg_id` swap/replay malformed input: copy seg_000001.ctseg into seg_000002.ctseg!
    {
        // First open cleanly, then swap seg2 on disk before CHECK TABLE and before reopen!
        let s_open = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
        fs::write(&seg2_path, &orig_seg1).unwrap();
        let check = s_open.check_table("t_sec").unwrap();
        let seg2_rep = check
            .iter()
            .find(|r| r.part_name == "seg_000002.ctseg")
            .expect("seg_000002 report");
        assert!(
            !seg2_rep.passed && seg2_rep.message.contains("seg_id mismatch"),
            "CHECK TABLE MUST catch seg_id swap/replay: {seg2_rep:?}"
        );
        drop(s_open);

        // Reopen MUST ALSO fail closed with Corruption (NOT silently quarantine)!
        let reopen_err = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone()));
        assert!(
            matches!(reopen_err, Err(DbError::Corruption(_))),
            "open_with_keyring MUST fail closed on seg_id swap/replay, got {:?}",
            reopen_err.err()
        );
        assert!(seg2_path.exists());
        fs::write(&seg2_path, &orig_seg2).unwrap();
    }
}

// =============================================================================
// 4. [P0-4] Post-Shred Memtable Purge & Post-Lock Unflushed Memtable Protection
// =============================================================================

// Exercise the storage guard independently with a live, synthetic key.
// This preserves the original corruption checks that a missing-key check
// would otherwise short-circuit once name reuse is refused.
#[test]
fn purged_memtable_still_rejects_reads_with_column_metadata_present() {
    let tmp = TempDir::new("tdb_memtable");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.key_ring = Some(KeyRing::new(1, [0x29; 32]));
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE ENCRYPTION KEY 'sample'").unwrap();
    db.query("CREATE TABLE patients (id Int64, ssn String ENCRYPTED WITH KEY 'sample') ENGINE=MergeTree ORDER BY id").unwrap();
    db.query("INSERT INTO patients VALUES (1, 'first')").unwrap();
    db.custom_tables().flush_table("patients").unwrap();
    db.query("INSERT INTO patients VALUES (2, 'second')").unwrap();
    db.custom_tables().purge_memtables_for_key("sample");
    assert_eq!(db.query("SELECT id FROM patients ORDER BY id").unwrap().rows.len(), 2);
    for sql in [
        "SELECT ssn FROM patients WHERE id = 2",
        "SELECT * FROM patients WHERE id = 2",
        "SELECT id, ssn FROM patients ORDER BY id",
    ] {
        let res = db.query(sql);
        assert!(matches!(res, Err(DbError::Corruption(_))), "{sql}: {res:?}");
    }
    assert!(db.custom_tables().flush_table("patients").is_err());
}

#[test]
fn post_shred_memtable_and_retired_name() {
    // 4A. A retired name cannot be assigned to a new column key.
    {
        let tmp = TempDir::new("p0_4_shred_mem");
        let mut cfg = DbConfig::new(&tmp.0);
        cfg.key_ring = Some(KeyRing::new(1, derive_key_from_secret("p0-4-shred-master")));
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE ENCRYPTION KEY 'pii_k' FROM SECRET 'pii-secret-1'")
            .unwrap();
        db.query("CREATE ENCRYPTION KEY 'ssn_k' FROM SECRET 'ssn-secret-1'")
            .unwrap();
        db.query(
            "CREATE TABLE patients (
                id Int64,
                email String ENCRYPTED WITH KEY 'pii_k',
                ssn String ENCRYPTED WITH KEY 'ssn_k',
                plan String
            ) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();

        // Row 1 flushed to .ctseg
        db.query("INSERT INTO patients VALUES (1, 'a@med.io', '111-11-1111', 'gold')")
            .unwrap();
        db.custom_tables().flush_table("patients").unwrap();

        // Row 2 left UNFLUSHED in memtable!
        db.query("INSERT INTO patients VALUES (2, 'b@med.io', '999-11-2222', 'silver')")
            .unwrap();

        // Shred `ssn_k` -> purges `ssn` from memtable in RAM!
        db.query("SHRED ENCRYPTION KEY 'ssn_k'").unwrap();

        // Non-shredded columns (`id`, `plan`, `email`) STILL return BOTH rows cleanly!
        let ok_plain = db
            .query("SELECT id, email, plan FROM patients ORDER BY id")
            .unwrap();
        assert_eq!(ok_plain.rows.len(), 2);
        assert_eq!(ok_plain.rows[1][1].as_str(), Some("b@med.io"));
        assert_eq!(ok_plain.rows[1][2].as_str(), Some("silver"));

        // Reading `ssn` fails with PermissionDenied while key is absent
        assert!(matches!(
            db.query("SELECT ssn FROM patients WHERE id = 2"),
            Err(DbError::PermissionDenied(_))
        ));

        // A different input still cannot claim the retired name.
        let create = db.query("CREATE ENCRYPTION KEY 'ssn_k' FROM SECRET 'brand-new-recreated-key'");
        assert!(matches!(create, Err(DbError::InvalidArgument(ref m)) if m.contains("retired")));
        assert_eq!(db.prove_erasure("ssn_k").unwrap().key_name, "ssn_k");

        for sql in [
            "SELECT ssn FROM patients WHERE id = 2",
            "SELECT * FROM patients WHERE id = 2",
            "SELECT id, ssn FROM patients ORDER BY id",
        ] {
            let res = db.query(sql);
            assert!(
                matches!(res, Err(DbError::PermissionDenied(ref m)) if m.contains("ssn_k")),
                "retired column must remain inaccessible for {sql}: {res:?}"
            );
        }
        // Flushing after a durable SHRED ENCRYPTION KEY must succeed cleanly (omitting the
        // shredded column block and truncating WAL) while preserving non-shredded columns and
        // keeping reads of the shredded column failing closed with PermissionDenied.
        db.custom_tables()
            .flush_table("patients")
            .expect("flush after SHRED ENCRYPTION KEY must succeed cleanly");
        let after_flush_plain = db
            .query("SELECT id, email, plan FROM patients ORDER BY id")
            .unwrap();
        assert_eq!(after_flush_plain.rows.len(), 2);
        assert_eq!(after_flush_plain.rows[1][1].as_str(), Some("b@med.io"));
        assert_eq!(after_flush_plain.rows[1][2].as_str(), Some("silver"));
        assert!(matches!(
            db.query("SELECT ssn FROM patients WHERE id = 2"),
            Err(DbError::PermissionDenied(ref m)) if m.contains("ssn_k")
        ));
    }
}

#[test]
fn post_lock_memtable_blocked() {

    // 4B. `KeyRing::lock_and_zeroize()` immediately blocks ALL unflushed memtable read/count/write/flush paths!
    {
        let tmp = TempDir::new("p0_4_lock_mem");
        let master = derive_key_from_secret("p0-4-lock-master-key");
        let kr = KeyRing::new(1, master);
        let store = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
        let schema = CustomTableSchema::new(
            "vault_mem",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("secret", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();

        // Insert 5 rows — DO NOT FLUSH (0 .ctseg segments; 100% in RAM memtable!)
        let mut batch = Vec::new();
        for i in 1..=5i64 {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert("secret".into(), JsonValue::String(format!("ram_secret_{i}")));
            batch.push(r);
        }
        store.insert_rows("vault_mem", batch).unwrap();
        assert_eq!(store.count_rows_fast("vault_mem", true).unwrap(), Some(5));

        // Lock and zeroize the KeyRing (Apple Class A lock)!
        kr.lock_and_zeroize().unwrap();

        assert!(matches!(
            store.scan_rows("vault_mem", true),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.scan_rows_filtered("vault_mem", true, &[], None),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.read_rows_filtered("vault_mem", &[], None, None),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.read_rows_filtered_topk("vault_mem", true, &[], None, "id", false, 3),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.count_rows_fast("vault_mem", true),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.aggregate_columnar_fast("vault_mem", true, None, &[CustomFastAgg::CountStar]),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.flush_table("vault_mem"),
            Err(DbError::PermissionDenied(_))
        ));
        let mut r6 = BTreeMap::new();
        r6.insert("id".into(), JsonValue::Int(6));
        r6.insert("secret".into(), JsonValue::String("blocked".into()));
        assert!(matches!(
            store.insert_rows("vault_mem", vec![r6]),
            Err(DbError::PermissionDenied(_))
        ));

        // Unlock -> all 5 rows readable again!
        kr.restore_master_key(1, master).unwrap();
        assert_eq!(store.scan_rows("vault_mem", true).unwrap().len(), 5);
    }
}

// =============================================================================
// 5. [P1-1] Crafted .ctseg Directory `count = u32::MAX` Rejected Without OOM
// =============================================================================

#[test]
fn crafted_ctseg_directory_u32_max_rejected_no_oom() {
    let tmp = TempDir::new("p1_1_oom");
    let store = CustomTableStore::open(&tmp.0).unwrap();
    let schema = CustomTableSchema::new(
        "t_oom",
        vec![CustomColDef::new("id", CustomColType::Int64)],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();
    let mut r = BTreeMap::new();
    r.insert("id".into(), JsonValue::Int(1));
    store.insert_rows("t_oom", vec![r]).unwrap();
    store.flush_table("t_oom").unwrap();

    // Craft a minimal valid-CRC `.ctseg` whose 4-byte directory claims `count = u32::MAX`!
    let dir_bytes = u32::MAX.to_le_bytes();
    let mut crafted = Vec::with_capacity(64 + 4 + 8);
    crafted.extend_from_slice(b"CTSG");
    crafted.extend_from_slice(&2u32.to_le_bytes()); // V2
    crafted.extend_from_slice(&1u64.to_le_bytes()); // seg_id = 1
    crafted.extend_from_slice(&1u64.to_le_bytes()); // row_count = 1
    crafted.extend_from_slice(&1u64.to_le_bytes()); // schema_version = 1
    crafted.extend_from_slice(&1u64.to_le_bytes()); // min_write_seq
    crafted.extend_from_slice(&1u64.to_le_bytes()); // max_write_seq
    crafted.extend_from_slice(&2u64.to_le_bytes()); // next_write_seq
    crafted.extend_from_slice(&(dir_bytes.len() as u32).to_le_bytes());
    crafted.extend_from_slice(&[0u8; 4]); // dir_crc placeholder
    crafted.extend_from_slice(&dir_bytes);
    crafted.extend_from_slice(&[0u8; 4]); // file_crc placeholder
    crafted.extend_from_slice(b"CTSG");
    recompute_ctseg_crcs(&mut crafted);

    let seg_path = tmp
        .0
        .join("custom_tables")
        .join("t_oom")
        .join("seg_000001.ctseg");
    fs::write(&seg_path, &crafted).unwrap();

    let reports = store.check_table("t_oom").unwrap();
    let seg_rep = reports
        .iter()
        .find(|rep| rep.part_name == "seg_000001.ctseg")
        .unwrap();
    assert!(
        !seg_rep.passed && seg_rep.message.contains("crafted .ctseg directory"),
        "crafted u32::MAX directory MUST fail cleanly without OOM: {seg_rep:?}"
    );
}

// =============================================================================
// 6. [P1-2] Whole-DB TDE Metadata Privacy & Wrong-Key Pruning Oracle Eliminated
// =============================================================================

#[test]
fn tde_metadata_privacy_and_wrong_key_pruning_oracle_eliminated() {
    let tmp = TempDir::new("p1_2_privacy_oracle");
    let master = derive_key_from_secret("p1-2-master-key-2026");
    let wrong = derive_key_from_secret("p1-2-wrong-key-2026");
    let kr = KeyRing::new(1, master);

    let store = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
    let schema = CustomTableSchema::new(
        "secret_finances",
        vec![
            CustomColDef::new("acct_id", CustomColType::Int64),
            CustomColDef::new("balance_cents", CustomColType::Int64),
            CustomColDef::new("secret_memo", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["acct_id".into()],
    );
    store.create_table(schema, false).unwrap();

    let distinct_acct: i64 = 424_242_424;
    let distinct_bal: i64 = 777_888_999_111;
    let mut rows = Vec::new();
    for i in 0..10i64 {
        let mut r = BTreeMap::new();
        r.insert("acct_id".into(), JsonValue::Int(distinct_acct + i));
        r.insert("balance_cents".into(), JsonValue::Int(distinct_bal + i));
        r.insert(
            "secret_memo".into(),
            JsonValue::String(format!("CONFIDENTIAL_MEMO_{i}")),
        );
        rows.push(r);
    }
    store.insert_rows("secret_finances", rows).unwrap();
    store.flush_table("secret_finances").unwrap();

    // 6A. Inspect raw disk bytes of catalog.json, manifest.json, and seg_000001.ctseg!
    let catalog_path = tmp.0.join("custom_tables").join("catalog.json");
    let manifest_path = tmp
        .0
        .join("custom_tables")
        .join("secret_finances")
        .join("manifest.json");
    let seg_path = tmp
        .0
        .join("custom_tables")
        .join("secret_finances")
        .join("seg_000001.ctseg");

    let catalog_bytes = fs::read(&catalog_path).unwrap();
    assert!(
        is_aead_envelope(&catalog_bytes),
        "catalog.json under Whole-DB TDE MUST be an AEAD envelope!"
    );
    assert!(!contains_subslice(&catalog_bytes, b"secret_finances"));
    assert!(!contains_subslice(&catalog_bytes, b"balance_cents"));
    assert!(!contains_subslice(&catalog_bytes, b"secret_memo"));

    let manifest_bytes = fs::read(&manifest_path).unwrap();
    assert!(
        is_aead_envelope(&manifest_bytes),
        "manifest.json under Whole-DB TDE MUST be an AEAD envelope!"
    );
    assert!(!contains_subslice(&manifest_bytes, b"active_seg_ids"));

    let seg_bytes = fs::read(&seg_path).unwrap();
    let dir_len = u32::from_le_bytes(seg_bytes[56..60].try_into().unwrap()) as usize;
    let dir_slice = &seg_bytes[64..64 + dir_len];
    assert!(
        is_aead_envelope(dir_slice),
        ".ctseg directory under Whole-DB TDE MUST be an AEAD envelope!"
    );
    assert!(!contains_subslice(&seg_bytes, b"balance_cents"));
    assert!(!contains_subslice(&seg_bytes, b"secret_memo"));
    assert!(
        !contains_subslice(&seg_bytes, &distinct_acct.to_le_bytes()),
        "numeric acct_id min/max zone map leaked in plaintext on disk!"
    );
    assert!(
        !contains_subslice(&seg_bytes, &distinct_bal.to_le_bytes()),
        "numeric balance_cents min/max zone map leaked in plaintext on disk!"
    );

    // 6B. Wrong-key pruning oracle elimination!
    // Swap the open store's live keyring to WRONG key and query predicates:
    // - INSIDE [min, max]
    // - OUTSIDE [min, max] (would have been zone-map pruned to Ok([]) before the fix!)
    // - CONTRADICTORY (would have returned Ok([]) via compile_ct_pred_plan == None!)
    store.set_key_ring(Some(KeyRing::new(1, wrong)));

    let pred_outside = CustomScanPredicate::eq("acct_id", JsonValue::Int(999_999_999));
    assert!(
        matches!(
            store.scan_rows_filtered("secret_finances", true, &[pred_outside], None),
            Err(DbError::Corruption(_))
        ),
        "wrong key MUST fail closed BEFORE zone-map pruning in scan_rows_filtered!"
    );

    let ct_outside = vec![CtColPred::EqNum("acct_id".into(), 999_999_999.0)];
    let ct_contradict = vec![
        CtColPred::GtNum("acct_id".into(), 500_000_000.0),
        CtColPred::LtNum("acct_id".into(), 100_000_000.0),
    ];
    for preds in [&ct_outside, &ct_contradict] {
        assert!(
            matches!(
                store.read_rows_filtered("secret_finances", preds, None, None),
                Err(DbError::Corruption(_))
            ),
            "wrong key MUST fail closed BEFORE pruning in read_rows_filtered!"
        );
        assert!(
            matches!(
                store.read_rows_filtered_topk("secret_finances", true, preds, None, "acct_id", false, 5),
                Err(DbError::Corruption(_))
            ),
            "wrong key MUST fail closed BEFORE pruning in read_rows_filtered_topk!"
        );
        assert!(
            matches!(
                store.aggregate_columnar_fast_filtered(
                    "secret_finances",
                    true,
                    preds,
                    None,
                    &[CustomFastAgg::CountStar],
                ),
                Err(DbError::Corruption(_))
            ),
            "wrong key MUST fail closed BEFORE pruning in aggregate_columnar_fast_filtered!"
        );
    }
    drop(store);

    // 6C. Plaintext downgrade on catalog.json & manifest.json under active TDE MUST fail closed!
    let orig_manifest = fs::read(&manifest_path).unwrap();
    fs::write(
        &manifest_path,
        br#"{"active_seg_ids":[1],"clean_deduped":true,"flushed_through_seq":11,"next_seg_id":2,"version":1}"#,
    )
    .unwrap();
    assert!(
        matches!(
            CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())),
            Err(DbError::Corruption(_))
        ),
        "plaintext manifest.json downgrade under TDE MUST fail closed!"
    );
    fs::write(&manifest_path, &orig_manifest).unwrap();

    let orig_catalog = fs::read(&catalog_path).unwrap();
    fs::write(&catalog_path, br#"{"tables":[],"version":2}"#).unwrap();
    assert!(
        matches!(
            CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())),
            Err(DbError::Corruption(_))
        ),
        "plaintext catalog.json downgrade under TDE MUST fail closed!"
    );
    fs::write(&catalog_path, &orig_catalog).unwrap();
    // Clean reopen succeeds
    let ok = CustomTableStore::open_with_keyring(&tmp.0, Some(kr)).unwrap();
    assert_eq!(ok.count_rows_fast("secret_finances", true).unwrap(), Some(10));
}

// =============================================================================
// 7. [P1-3] CHECK TABLE Passes After DROP COLUMN on ENCRYPTED WITH KEY Column
// =============================================================================

#[test]
fn check_table_passes_after_drop_column_on_encrypted_with_key() {
    let tmp = TempDir::new("p1_3_drop_check");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.key_ring = Some(KeyRing::new(1, derive_key_from_secret("p1-3-master")));
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE ENCRYPTION KEY 'drop_k' FROM SECRET 'drop-col-secret-2026'")
        .unwrap();
    db.query(
        "CREATE TABLE t_drop_enc (
            id Int64,
            ssn String ENCRYPTED WITH KEY 'drop_k',
            note String
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO t_drop_enc VALUES (1, '123-45-6789', 'hello'), (2, '987-65-4321', 'world')")
        .unwrap();
    db.custom_tables().flush_table("t_drop_enc").unwrap();

    // Drop the ENCRYPTED WITH KEY column (historical .ctseg still holds its block!)
    db.query("ALTER TABLE t_drop_enc DROP COLUMN ssn").unwrap();

    let check1 = db.custom_tables().check_table("t_drop_enc").unwrap();
    assert!(
        check1.iter().all(|r| r.passed),
        "CHECK TABLE MUST pass after DROP COLUMN on ENCRYPTED WITH KEY column: {check1:?}"
    );

    // Even after shredding the dropped column's key, CHECK TABLE MUST STILL pass!
    db.query("SHRED ENCRYPTION KEY 'drop_k'").unwrap();
    let check2 = db.custom_tables().check_table("t_drop_enc").unwrap();
    assert!(
        check2.iter().all(|r| r.passed),
        "CHECK TABLE MUST still pass after shredding dropped column's key: {check2:?}"
    );
}

// =============================================================================
// 8. [P1-4] Atomic RENAME TABLE on Encrypted TDE Table
// =============================================================================

#[test]
fn atomic_rename_table_tde_rekeys_aad_and_preserves_old_on_error() {
    let tmp = TempDir::new("p1_4_rename");
    let master = derive_key_from_secret("p1-4-rename-master");
    let kr = KeyRing::new(1, master);

    let store = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
    let schema = CustomTableSchema::new(
        "t_src",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("secret", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();
    let mut r1 = BTreeMap::new();
    r1.insert("id".into(), JsonValue::Int(1));
    r1.insert("secret".into(), JsonValue::String("flushed_secret".into()));
    store.insert_rows("t_src", vec![r1]).unwrap();
    store.flush_table("t_src").unwrap();
    let mut r2 = BTreeMap::new();
    r2.insert("id".into(), JsonValue::Int(2));
    r2.insert("secret".into(), JsonValue::String("memtable_secret".into()));
    store.insert_rows("t_src", vec![r2]).unwrap();

    // Failed rename while KeyRing is locked -> MUST fail closed and leave `t_src` 100% intact!
    kr.lock_and_zeroize().unwrap();
    assert!(store
        .rename_table("t_src", "t_fail", None, true, None)
        .is_err());
    kr.restore_master_key(1, master).unwrap();
    assert_eq!(store.scan_rows("t_src", true).unwrap().len(), 2);
    assert!(!tmp.0.join("custom_tables").join("t_fail").exists());

    // Successful atomic rename -> re-keys manifest, .ctseg dir, and column blocks to `t_dst`!
    store
        .rename_table("t_src", "t_dst", None, true, None)
        .unwrap();
    assert!(!tmp.0.join("custom_tables").join("t_src").exists());
    drop(store);

    // Reopen from disk -> verifies catalog, manifest AAD (`t_dst`), .ctseg dir AAD (`t_dst`), blocks AAD!
    let reopened = CustomTableStore::open_with_keyring(&tmp.0, Some(kr)).unwrap();
    let rows = reopened.scan_rows("t_dst", true).unwrap();
    assert_eq!(rows.len(), 2);
    let check = reopened.check_table("t_dst").unwrap();
    assert!(
        check.iter().all(|r| r.passed),
        "CHECK TABLE t_dst after atomic TDE rename MUST pass: {check:?}"
    );
}

// =============================================================================
// 9. [P0-11] CREATE TABLE IF NOT EXISTS <builtin> (... ENCRYPTED ...) Rejected
// =============================================================================

#[test]
fn create_table_if_not_exists_builtin_with_encrypted_rejected() {
    let tmp = TempDir::new("p0_11_builtin");
    let master = derive_key_from_secret("p0-11-master-key");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.key_ring = Some(KeyRing::new(1, master));
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE ENCRYPTION KEY 'k_bi'").unwrap();

    for sql in [
        "CREATE TABLE IF NOT EXISTS spans (ssn String ENCRYPTED)",
        "CREATE TABLE IF NOT EXISTS spans (ssn String ENCRYPTED WITH KEY 'k_bi')",
        "CREATE TABLE IF NOT EXISTS scores (secret String ENCRYPTED)",
        "CREATE TABLE IF NOT EXISTS annotations (token String ENCRYPTED WITH KEY 'k_bi')",
        "CREATE TABLE IF NOT EXISTS users (pii String ENCRYPTED)",
        "CREATE TABLE IF NOT EXISTS conversations (secret String ENCRYPTED)",
        "CREATE TABLE IF NOT EXISTS observations (secret String ENCRYPTED)",
    ] {
        let res = db.query(sql);
        assert!(
            matches!(res, Err(DbError::InvalidArgument(_))),
            "built-in table DDL `{sql}` with ENCRYPTED MUST be rejected with InvalidArgument, got {res:?}"
        );
    }
}

// =============================================================================
// 10. [P1-11] SQL FROM SECRET Uses Memory-Hard `derive_key_hardened_passphrase`
// =============================================================================

#[test]
fn sql_from_secret_uses_memory_hard_kdf() {
    let tmp = TempDir::new("p1_11_kdf");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.key_ring = Some(KeyRing::new(1, derive_key_from_secret("p1-11-master")));
    let db = TrajectDb::open(cfg).unwrap();

    let pass_v1 = "hardened-kdf-secret-v1-2026";
    let pass_v2 = "hardened-kdf-secret-v2-2026";
    db.query(&format!(
        "CREATE ENCRYPTION KEY 'k_hard' FROM SECRET '{pass_v1}'"
    ))
    .unwrap();
    db.query(
        "CREATE TABLE t_kdf (
            id Int64,
            secret String ENCRYPTED WITH KEY 'k_hard'
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO t_kdf VALUES (1, 'v1_payload')")
        .unwrap();
    db.custom_tables().flush_table("t_kdf").unwrap();

    // Rotate using FROM SECRET -> must ALSO derive with `derive_key_hardened_passphrase`!
    db.query(&format!(
        "ROTATE ENCRYPTION KEY 'k_hard' FROM SECRET '{pass_v2}'"
    ))
    .unwrap();
    db.query("INSERT INTO t_kdf VALUES (2, 'v2_payload')")
        .unwrap();
    db.custom_tables().flush_table("t_kdf").unwrap();
    drop(db);

    let salt = b"trajectdb-named-key:k_hard";

    let master_kdf = derive_key_from_secret("p1-11-master");
    // Legacy fast HKDF (`derive_key_with_salt`) MUST FAIL decryption!
    let legacy_kr = KeyRing::new(1, master_kdf);
    legacy_kr
        .register_named_key("k_hard", derive_key_with_salt(pass_v1, salt))
        .unwrap();
    legacy_kr
        .rotate_named_key("k_hard", derive_key_with_salt(pass_v2, salt))
        .unwrap();
    let legacy_store = CustomTableStore::open_with_keyring(&tmp.0, Some(legacy_kr)).unwrap();
    assert!(
        matches!(
            legacy_store.scan_rows("t_kdf", true),
            Err(DbError::Corruption(_))
        ),
        "legacy fast HKDF key MUST NOT decrypt SQL FROM SECRET ciphertexts!"
    );

    // Deterministic name-derived `derive_key_hardened_passphrase(..., 8)` MUST ALSO FAIL because
    // SQL `FROM SECRET` derives every key/rotation with a unique random 16-byte OS-RNG salt +
    // PBKDF2-HMAC-SHA256 (>= 600,000 iterations).
    let name_derived_kr = KeyRing::new(1, master_kdf);
    name_derived_kr
        .register_named_key("k_hard", derive_key_hardened_passphrase(pass_v1, salt, 8))
        .unwrap();
    name_derived_kr
        .rotate_named_key("k_hard", derive_key_hardened_passphrase(pass_v2, salt, 8))
        .unwrap();
    let det_store = CustomTableStore::open_with_keyring(&tmp.0, Some(name_derived_kr)).unwrap();
    assert!(
        matches!(
            det_store.scan_rows("t_kdf", true),
            Err(DbError::Corruption(_))
        ),
        "deterministic name-derived salt MUST NOT decrypt random-salt PBKDF2 SQL FROM SECRET ciphertexts!"
    );

    // Reopening the database with the master KeyRing loads the sealed named keys and decrypts BOTH kid=1 and kid=2!
    let mut reopen_cfg = DbConfig::new(&tmp.0);
    reopen_cfg.key_ring = Some(KeyRing::new(1, master_kdf));
    let reopened = TrajectDb::open(reopen_cfg).unwrap();
    let q = reopened
        .query("SELECT id, secret FROM t_kdf ORDER BY id")
        .unwrap();
    assert_eq!(q.rows.len(), 2);
    assert_eq!(q.rows[0][1].as_str(), Some("v1_payload"));
    assert_eq!(q.rows[1][1].as_str(), Some("v2_payload"));
}

// =============================================================================
// 11. [P1-10] `/api/v1/security/*` Requires `is_superuser` (403 for `can_admin`)
// =============================================================================

#[test]
fn security_routes_require_superuser_not_can_admin() {
    let tmp = TempDir::new("p1_10_routes_su");
    let master = derive_key_from_secret("p1-10-kms-master");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.api_keys = vec!["static_su_key".into()];
    cfg.key_ring = Some(KeyRing::new(1, master));
    let db = TrajectDb::open(cfg).unwrap();

    // Non-superuser RBAC role with `can_admin = true, is_superuser = false`!
    db.create_role(RoleDef {
        role_name: "ops_can_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("ops_can_admin_key".into()),
        created_ns: 1,
    })
    .unwrap();

    let srv = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    let oidc_body = br#"{"issuer":"https://evil.idp","audience":"trajectdb","hs256_secret":"attacker-secret-key-32-bytes-long!","admin_roles":["admin"]}"#;

    // Non-superuser `can_admin` MUST receive HTTP 403 on ALL `/api/v1/security/*` endpoints!
    let (st1, _) = http_req(
        &addr,
        "POST",
        "/api/v1/security/kms/rotate",
        &[("X-Api-Key", "ops_can_admin_key")],
        b"{}",
    );
    assert_eq!(st1, 403, "non-superuser can_admin MUST get 403 on KMS rotate");

    let (st2, _) = http_req(
        &addr,
        "POST",
        "/api/v1/security/oidc",
        &[("X-Api-Key", "ops_can_admin_key")],
        oidc_body,
    );
    assert_eq!(st2, 403, "non-superuser can_admin MUST get 403 on POST OIDC");

    let (st3, _) = http_req(
        &addr,
        "GET",
        "/api/v1/security/oidc",
        &[("X-Api-Key", "ops_can_admin_key")],
        &[],
    );
    assert_eq!(st3, 403, "non-superuser can_admin MUST get 403 on GET OIDC");

    // True superuser (`static_su_key`) MUST succeed (200) on `/api/v1/security/oidc`!
    let (st_ok_get, _) = http_req(
        &addr,
        "GET",
        "/api/v1/security/oidc",
        &[("X-Api-Key", "static_su_key")],
        &[],
    );
    assert_eq!(st_ok_get, 200);

    let (st_ok_post, _) = http_req(
        &addr,
        "POST",
        "/api/v1/security/oidc",
        &[("X-Api-Key", "static_su_key")],
        oidc_body,
    );
    assert_eq!(st_ok_post, 200);

    srv.stop();
}

// =============================================================================
// 12. [P0-10 Routes Side] HTTP Audit Log SQL Secret Redaction (`siem_audit.jsonl`)
// =============================================================================

#[test]
fn http_audit_log_redacts_all_sql_secrets_and_prepared_params() {
    let tmp = TempDir::new("p0_10_http_audit");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.api_keys = vec!["su_audit_key".into()];
    cfg.key_ring = Some(KeyRing::new(1, derive_key_from_secret("p0-10-audit-master")));
    let db = TrajectDb::open(cfg).unwrap();

    let srv = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    let secrets = [
        "SUPER_SECRET_ROLE_KEY_111",
        "SUPER_SECRET_KMS_PASS_222",
        "SUPER_SECRET_ROT_PASS_333",
        "SUPER_SECRET_PREP_444",
        "SUPER_SECRET_EXEC_555",
        "SUPER_SECRET_EXPLAIN_666",
        "SUPER_SECRET_DOLLAR_777",
    ];

    let queries = [
        format!(
            "CREATE ROLE audited_r API_KEY '{}'",
            secrets[0]
        ),
        format!(
            "CREATE ENCRYPTION KEY 'k_aud' FROM SECRET '{}'",
            secrets[1]
        ),
        format!(
            "ROTATE ENCRYPTION KEY 'k_aud' FROM SECRET '{}'",
            secrets[2]
        ),
        format!(
            "PREPARE p_sec AS SELECT '{}'",
            secrets[3]
        ),
        format!(
            "EXECUTE p_sec ('{}')",
            secrets[4]
        ),
        format!(
            "EXPLAIN CREATE ENCRYPTION KEY 'k_exp' FROM SECRET '{}'",
            secrets[5]
        ),
        // Malformed SQL carrying tagged dollar-quoted secret -> must STILL be redacted!
        format!(
            "CREATE ENCRYPTION KEY 'k_bad' FROM SECRET $tok${}$tok$ INVALID SYNTAX",
            secrets[6]
        ),
    ];

    for sql in &queries {
        let mut body = BTreeMap::new();
        body.insert("query".into(), JsonValue::String(sql.clone()));
        let payload = JsonValue::Object(body).to_canonical_string();
        let (_st, _resp) = http_req(
            &addr,
            "POST",
            "/api/v1/query",
            &[
                ("X-Api-Key", "su_audit_key"),
                ("Content-Type", "application/json"),
            ],
            payload.as_bytes(),
        );
    }

    srv.stop();

    let audit_path = tmp.0.join("audit").join("siem_audit.jsonl");
    let audit_text = fs::read_to_string(&audit_path).expect("read siem_audit.jsonl");
    assert!(
        audit_text.contains("sql.query"),
        "expected sql.query audit entries in siem_audit.jsonl"
    );
    for secret in secrets {
        assert!(
            !audit_text.contains(secret),
            "LEAK DETECTED: plaintext secret '{secret}' appeared in siem_audit.jsonl!\nAudit log:\n{audit_text}"
        );
    }
}
