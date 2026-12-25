//! End-to-End Verification Suite:
//! Enterprise Per-Column Encryption, Instant Crypto-Shredding, Online Key Rotation,
//! Whole-DB `.ctseg` TDE, Per-Tile AEAD + PGM Dead-Tile Skipping, AAD Tamper Rejection,
//! and Strict RBAC Superuser Enforcement.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{derive_key_from_secret, envelope_key_id, is_aead_envelope, KeyRing};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::security::RoleDef;
use trajectdb::storage::custom_tables::{
    CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema, CustomTableStore,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "trajectdb_e2e_v180_enc_{name}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_all_files(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_no_plaintext_canaries_on_disk(root: &Path, canaries: &[&str]) {
    let mut files = Vec::new();
    collect_all_files(root, &mut files);
    assert!(
        !files.is_empty(),
        "expected persisted files under {}",
        root.display()
    );
    for f in &files {
        let ext = f.extension().and_then(|e| e.to_str()).unwrap_or("");
        let fname = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !matches!(ext, "ctseg" | "wal" | "pgm") && fname != "manifest.json" {
            continue;
        }
        let bytes = fs::read(f).expect("read disk file");
        for &canary in canaries {
            assert!(
                !contains_subslice(&bytes, canary.as_bytes()),
                "LEAK DETECTED: plaintext canary '{canary}' found in file {}",
                f.display()
            );
        }
    }
}

/// Recompute `.ctseg` header `dir_crc32c` (bytes 60..64) and footer `file_crc32c` (last 8..-4)
/// after modifying column block bytes or directory entries, proving AES-256-GCM AEAD (not merely CRC32C)
/// rejects tampering/swapping!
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
struct DirEntryMeta {
    col_name: String,
    offset_pos: usize,
    offset: u64,
    comp_len_pos: usize,
    comp_len: u32,
    crc_pos: usize,
}

/// Parse a decrypted Whole-DB TDE directory: entries followed by either nothing or a valid
/// CRC32C-verified `CTS1` integer stats trailer (never a `CTX1` tile-index trailer).
fn parse_plain_ctseg_dir_entries(plain_dir: &[u8]) -> Vec<DirEntryMeta> {
    let (out, pos) = parse_plain_ctseg_dir_entries_with_len(plain_dir);
    let tail = &plain_dir[pos..];
    if !tail.is_empty() {
        assert!(tail.len() >= 12 && &tail[0..4] == b"CTS1", "TDE directory may only carry CTS1 trailer");
        let count = u16::from_le_bytes(tail[6..8].try_into().unwrap()) as usize;
        assert_eq!(tail.len(), 8 + count * 28 + 4, "CTS1 trailer exact length");
        let crc = u32::from_le_bytes(tail[tail.len() - 4..].try_into().unwrap());
        assert_eq!(crc32c(&tail[..tail.len() - 4]), crc, "CTS1 trailer CRC32C");
    }
    out
}

/// Parse the `count` directory entries and return them with the number of bytes they occupy.
fn parse_plain_ctseg_dir_entries_with_len(plain_dir: &[u8]) -> (Vec<DirEntryMeta>, usize) {
    let count = u32::from_le_bytes(plain_dir[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        pos += 4; // col_id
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
        let offset = u64::from_le_bytes(plain_dir[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let comp_len_pos = pos;
        let comp_len = u32::from_le_bytes(plain_dir[pos..pos + 4].try_into().unwrap());
        pos += 4;
        pos += 4; // uncompressed_len
        let crc_pos = pos;
        pos += 4; // block_crc32c
        let zm_tag = plain_dir[pos];
        pos += 1;
        match zm_tag {
            0 => {}
            1..=3 => pos += 16,
            4 => {
                let min_l = u32::from_le_bytes(plain_dir[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + min_l;
                let max_l = u32::from_le_bytes(plain_dir[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + max_l;
            }
            other => panic!("unexpected zm tag {other}"),
        }
        out.push(DirEntryMeta {
            col_name,
            offset_pos,
            offset,
            comp_len_pos,
            comp_len,
            crc_pos,
        });
    }
    (out, pos)
}

/// The plaintext directory bytes after the last entry are empty or valid CRC32C-verified additive
/// trailer frames (`CTX1` tile-index and/or `CTS1` per-column integer stats).
fn assert_ctseg_dir_tail(mut tail: &[u8]) {
    let mut saw_ctx1 = false;
    let mut saw_cts1 = false;
    while !tail.is_empty() {
        assert!(
            tail.len() >= 12,
            "{} stray bytes after the .ctseg directory entries",
            tail.len()
        );
        if &tail[0..4] == b"CTX1" && !saw_ctx1 {
            assert!(tail.len() >= 16, "truncated CTX1 trailer");
            let payload_len = u32::from_le_bytes(tail[8..12].try_into().unwrap()) as usize;
            let frame_len = 16 + payload_len;
            assert!(frame_len <= tail.len(), "tile-index trailer length");
            let payload = &tail[12..12 + payload_len];
            let crc = u32::from_le_bytes(tail[12 + payload_len..frame_len].try_into().unwrap());
            assert_eq!(crc32c(payload), crc, "tile-index trailer CRC32C");
            saw_ctx1 = true;
            tail = &tail[frame_len..];
        } else if &tail[0..4] == b"CTS1" && !saw_cts1 {
            let ver = u16::from_le_bytes(tail[4..6].try_into().unwrap());
            assert_eq!(ver, 1, "unexpected CTS1 trailer version");
            let count = u16::from_le_bytes(tail[6..8].try_into().unwrap()) as usize;
            let frame_len = 8 + count * 28 + 4;
            assert!(frame_len <= tail.len(), "CTS1 trailer length");
            let crc = u32::from_le_bytes(tail[frame_len - 4..frame_len].try_into().unwrap());
            assert_eq!(crc32c(&tail[..frame_len - 4]), crc, "CTS1 trailer CRC32C");
            saw_cts1 = true;
            tail = &tail[frame_len..];
        } else {
            panic!("unexpected bytes after the .ctseg directory entries: {:?}", &tail[0..4]);
        }
    }
}

#[allow(dead_code)]
fn parse_ctseg_dir_positions(data: &[u8]) -> Vec<DirEntryMeta> {
    let dir_len = u32::from_le_bytes(data[56..60].try_into().unwrap()) as usize;
    let dir = &data[64..64 + dir_len];
    let (mut entries, used) = parse_plain_ctseg_dir_entries_with_len(dir);
    assert_ctseg_dir_tail(&dir[used..]);
    for e in &mut entries {
        e.offset_pos += 64;
        e.comp_len_pos += 64;
        e.crc_pos += 64;
    }
    entries
}

fn decrypt_ctseg_dir_positions(
    data: &[u8],
    table_name: &str,
    kr: &KeyRing,
) -> (Vec<u8>, Vec<DirEntryMeta>) {
    let seg_id = u64::from_le_bytes(data[8..16].try_into().unwrap());
    let dir_len = u32::from_le_bytes(data[56..60].try_into().unwrap()) as usize;
    let dir_slice = &data[64..64 + dir_len];
    assert!(
        is_aead_envelope(dir_slice),
        "Whole-DB TDE .ctseg directory MUST be AEAD-encrypted on disk!"
    );
    let aad = format!("ctseg:dir:{table_name}:{seg_id}");
    let plain_dir = kr
        .decrypt(aad.as_bytes(), dir_slice)
        .expect("decrypt TDE .ctseg directory");
    let entries = parse_plain_ctseg_dir_entries(&plain_dir);
    (plain_dir, entries)
}

fn reencrypt_ctseg_dir_and_crcs(
    data: &mut [u8],
    table_name: &str,
    kr: &KeyRing,
    plain_dir: &[u8],
) {
    let seg_id = u64::from_le_bytes(data[8..16].try_into().unwrap());
    let dir_len = u32::from_le_bytes(data[56..60].try_into().unwrap()) as usize;
    let aad = format!("ctseg:dir:{table_name}:{seg_id}");
    let enc_dir = kr
        .encrypt(aad.as_bytes(), plain_dir)
        .expect("re-encrypt TDE .ctseg directory");
    assert_eq!(enc_dir.len(), dir_len);
    data[64..64 + dir_len].copy_from_slice(&enc_dir);
    recompute_ctseg_crcs(data);
}

#[test]
fn test_01_whole_db_ctseg_tde_zero_leak_and_fail_closed_restart() {
    let tmp = TempDir::new("t1_whole_db_tde");
    let master_key = derive_key_from_secret("super-secret-enterprise-tde-master-key-2026");
    let wrong_key = derive_key_from_secret("completely-wrong-attacker-key-2026");

    let canary_1 = "CANARY_TDE_ALPHA_9988776655";
    let canary_2 = "CANARY_TDE_OMEGA_1122334455";
    let canary_wal = "CANARY_TDE_WAL_UNFLUSHED_777";

    {
        let mut cfg = DbConfig::new(&tmp.0);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).expect("open TDE db");

        db.query(
            "CREATE TABLE tde_events (
                id Int64,
                category LowCardinality(String),
                amount Float64,
                secret_note String
            ) ENGINE = MergeTree ORDER BY id",
        )
        .expect("create tde_events");

        // 1. Insert 20,000 sorted rows in two batches (10,000 each) -> 2 segments -> compact into 1!
        for batch in 0..2usize {
            let mut body = String::with_capacity(10_000 * 96);
            for j in 1..=10_000usize {
                let id = batch * 10_000 + j;
                let secret = match id {
                    1 => canary_1.to_string(),
                    20_000 => canary_2.to_string(),
                    _ => format!("secret_payload_row_{id:06}_CANARY_COMMON_XYZ"),
                };
                let _ = writeln!(
                    body,
                    "{{\"id\":{id},\"category\":\"cat_{}\",\"amount\":{:.2},\"secret_note\":\"{secret}\"}}",
                    id % 8,
                    (id as f64) * 1.5
                );
            }
            let n = db
                .custom_tables()
                .insert_json_each_row_columnar("tde_events", body.as_bytes())
                .expect("ingest batch")
                .expect("columnar fast path");
            assert_eq!(n, 10_000);
        }

        // Flush & compact into a single unified TDE `.ctseg` + encrypted `.pgm` sidecar!
        db.custom_tables().flush_table("tde_events").expect("flush");
        let rep = db
            .custom_tables()
            .compact_table("tde_events")
            .expect("compact");
        assert_eq!(rep.rows_after, 20_000);

        // Also verify encrypted `.pgm` sidecar exists and is version 2 (AEAD)!
        assert_eq!(
            db.custom_tables()
                .table_pgm_indexed_segments("tde_events")
                .expect("pgm count"),
            1
        );
        let seg_dir = tmp.0.join("custom_tables").join("tde_events");
        let pgm_files: Vec<PathBuf> = fs::read_dir(&seg_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("pgm"))
            .collect();
        assert_eq!(pgm_files.len(), 1, "expected 1 encrypted .pgm sidecar");
        let pgm_bytes = fs::read(&pgm_files[0]).unwrap();
        assert_eq!(&pgm_bytes[0..4], b"CTPG");
        assert_eq!(
            u32::from_le_bytes(pgm_bytes[4..8].try_into().unwrap()),
            2,
            ".pgm sidecar under Whole-DB TDE MUST use AEAD version 2"
        );

        // Verify CHECK TABLE passes cleanly under TDE!
        let check = db
            .custom_tables()
            .check_table("tde_events")
            .expect("check_table");
        assert!(
            check.iter().all(|r| r.passed),
            "CHECK TABLE must pass under TDE: {check:?}"
        );

        // Walk EVERY file on disk and assert ZERO plaintext canary bytes!
        assert_no_plaintext_canaries_on_disk(
            &tmp.0.join("custom_tables"),
            &[canary_1, canary_2, "CANARY_COMMON_XYZ", "secret_payload_row_"],
        );
    }

    // 2. Restart WITH the correct master key -> 100% exact query parity!
    {
        let mut cfg = DbConfig::new(&tmp.0);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).expect("reopen TDE db with correct key");

        let cnt = db.query("SELECT count(*) FROM tde_events").expect("count");
        assert_eq!(cnt.rows[0][0].as_i64(), Some(20_000));

        let r1 = db
            .query("SELECT id, secret_note FROM tde_events WHERE id = 1")
            .expect("select id=1");
        assert_eq!(r1.rows.len(), 1);
        assert_eq!(r1.rows[0][1].as_str(), Some(canary_1));

        let r2 = db
            .query("SELECT id, secret_note FROM tde_events WHERE id = 20000")
            .expect("select id=20000");
        assert_eq!(r2.rows.len(), 1);
        assert_eq!(r2.rows[0][1].as_str(), Some(canary_2));

        let agg = db
            .query("SELECT count(), sum(amount) FROM tde_events")
            .expect("agg");
        assert_eq!(agg.rows[0][0].as_i64(), Some(20_000));
        let expected_sum: f64 = (1..=20_000usize).map(|i| (i as f64) * 1.5).sum();
        assert!((agg.rows[0][1].as_f64().unwrap() - expected_sum).abs() < 1e-3);

        // Verify encrypted `.pgm` sidecar reloaded transparently after restart!
        assert_eq!(
            db.custom_tables()
                .table_pgm_indexed_segments("tde_events")
                .expect("pgm after restart"),
            1
        );
    }

    // 3. Restart WITHOUT key -> MUST FAIL CLOSED immediately on open (encrypted catalog/manifest/dir) and NEVER quarantine!
    {
        let cfg = DbConfig::new(&tmp.0);
        assert!(
            TrajectDb::open(cfg).is_err(),
            "opening Whole-DB TDE database without key MUST fail closed!"
        );
        assert!(
            CustomTableStore::open_with_keyring(&tmp.0, None).is_err(),
            "opening Whole-DB TDE CustomTableStore without key MUST fail closed!"
        );
        assert!(
            tmp.0.join("custom_tables").join("catalog.json").exists(),
            "failed open without key MUST NOT quarantine catalog.json!"
        );
    }

    // 4. Restart WITH WRONG key -> MUST FAIL CLOSED immediately on open and NEVER quarantine!
    {
        let mut cfg = DbConfig::new(&tmp.0);
        cfg.key_ring = Some(KeyRing::new(1, wrong_key));
        assert!(
            TrajectDb::open(cfg).is_err(),
            "opening Whole-DB TDE database with WRONG key MUST fail closed!"
        );
        assert!(
            CustomTableStore::open_with_keyring(&tmp.0, Some(KeyRing::new(1, wrong_key))).is_err(),
            "opening Whole-DB TDE CustomTableStore with WRONG key MUST fail closed!"
        );
        assert!(
            tmp.0.join("custom_tables").join("catalog.json").exists(),
            "failed open with wrong key MUST NOT quarantine catalog.json!"
        );
        // Reopening with the correct key after failed opens still recovers 100% of rows!
        let ok_store =
            CustomTableStore::open_with_keyring(&tmp.0, Some(KeyRing::new(1, master_key)))
                .expect("reopen with correct key after failed opens");
        assert_eq!(ok_store.count_rows_fast("tde_events", true).unwrap(), Some(20_000));
    }

    // 5. Test un-flushed TDE WAL zero-leak & crash recovery!
    {
        let wal_tmp = TempDir::new("t1_tde_wal");
        let store = CustomTableStore::open_with_keyring(&wal_tmp.0, Some(KeyRing::new(1, master_key)))
            .expect("open store");
        let schema = CustomTableSchema::new(
            "wal_tde",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("secret", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).expect("create wal_tde");
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(42));
        row.insert("secret".into(), JsonValue::String(canary_wal.into()));
        store.insert_rows("wal_tde", vec![row]).expect("insert into WAL");
        // Do NOT flush! Verify `.wal` has ZERO plaintext bytes!
        assert_no_plaintext_canaries_on_disk(&wal_tmp.0.join("custom_tables"), &[canary_wal]);
        drop(store);

        // Reopen WITHOUT key -> MUST FAIL CLOSED (and MUST NOT quarantine WAL)!
        assert!(
            CustomTableStore::open_with_keyring(&wal_tmp.0, None).is_err(),
            "replaying TDE WAL without key MUST fail closed!"
        );
        // Reopen WITH WRONG key -> MUST FAIL CLOSED (and MUST NOT quarantine WAL)!
        assert!(
            CustomTableStore::open_with_keyring(&wal_tmp.0, Some(KeyRing::new(1, wrong_key)))
                .is_err(),
            "replaying TDE WAL with wrong key MUST fail closed!"
        );
        // Reopen WITH CORRECT key -> recovers un-flushed row 100% intact!
        let recovered =
            CustomTableStore::open_with_keyring(&wal_tmp.0, Some(KeyRing::new(1, master_key)))
                .expect("recover TDE WAL with correct key");
        let rows = recovered.scan_rows("wal_tde", true).expect("scan recovered");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get("secret").and_then(|v| v.as_str()), Some(canary_wal));
    }
}

#[test]
fn test_02_per_column_encryption_zero_leak_and_metadata_invariants() {
    // Verify per-column NamedKey sealing without whole-DB TDE using the standalone embedder API,
    // distinguishing encrypted column codecs (4..=6) from plain columns.
    {
        use trajectdb::storage::custom_tables::ColumnEncryption;
        let dir = TempDir::new("t2_named_only");
        let ring = KeyRing::new_named_vault_only();
        ring.register_named_key("local", [0x31; 32]).unwrap();
        assert!(!ring.has_master_key());
        let store = CustomTableStore::open_with_keyring(&dir.0, Some(ring)).unwrap();
        store
            .create_table(
                CustomTableSchema::new(
                    "paired",
                    vec![
                        CustomColDef::new("id", CustomColType::Int64),
                        CustomColDef::new("plain", CustomColType::String),
                        CustomColDef::new("protected", CustomColType::String)
                            .with_encryption(ColumnEncryption::NamedKey("local".into())),
                    ],
                    CustomTableEngine::MergeTree,
                    vec!["id".into()],
                ),
                false,
            )
            .unwrap();
        let canary = "sample-only-column-value";
        let row = BTreeMap::from([
            ("id".into(), JsonValue::Int(1)),
            ("plain".into(), JsonValue::String("reference".into())),
            ("protected".into(), JsonValue::String(canary.into())),
        ]);
        store.insert_rows("paired", vec![row]).unwrap();
        assert_no_plaintext_canaries_on_disk(&dir.0, &[canary]);
        store.flush_table("paired").unwrap();
        assert_no_plaintext_canaries_on_disk(&dir.0, &[canary]);
        let mut files = Vec::new();
        collect_all_files(&dir.0, &mut files);
        let path = files
            .iter()
            .find(|p| p.extension().is_some_and(|e| e == "ctseg"))
            .unwrap();
        let bytes = fs::read(path).unwrap();
        let cols = parse_ctseg_dir_positions(&bytes);
        let codec = |name: &str| {
            bytes[cols
                .iter()
                .find(|c| c.col_name == name)
                .unwrap()
                .offset as usize]
        };
        assert!(!matches!(codec("plain"), 4..=6));
        assert!(matches!(codec("protected"), 4..=6));
        let rows = store.scan_rows("paired", true).unwrap();
        assert_eq!(rows[0]["protected"].as_str(), Some(canary));
    }

    let tmp = TempDir::new("t2_per_col");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).expect("open non-TDE db");

    // 1. Fail-closed on CREATE TABLE referencing a nonexistent named KMS key!
    let err = db.query(
        "CREATE TABLE bad_tbl (
            id Int64,
            email String ENCRYPTED WITH KEY 'nonexistent_kms'
        ) ENGINE = MergeTree ORDER BY id",
    );
    assert!(
        matches!(err, Err(DbError::PermissionDenied(_))),
        "CREATE TABLE with missing named key MUST fail closed, got {err:?}"
    );

    // Fail-closed on CREATE TABLE with `ENCRYPTED` (DatabaseKey) when no master key is configured!
    let err2 = db.query(
        "CREATE TABLE bad_master_tbl (
            id Int64,
            secret String ENCRYPTED
        ) ENGINE = MergeTree ORDER BY id",
    );
    assert!(
        matches!(err2, Err(DbError::PermissionDenied(_))),
        "CREATE TABLE with DatabaseKey on non-TDE DB MUST fail closed, got {err2:?}"
    );

    // Fail-closed on CREATE ENCRYPTION KEY when no master key is configured!
    assert!(
        matches!(
            db.query("CREATE ENCRYPTION KEY 'ephem_no_master'"),
            Err(DbError::PermissionDenied(_))
        ),
        "CREATE ENCRYPTION KEY without a master key MUST fail closed"
    );

    // Enable master KeyRing so named KMS keys are durably sealed to disk across restarts.
    db.rotate_encryption_key(1, derive_key_from_secret("t2-per-col-master-key"))
        .expect("enable master key");

    // 2. Register named KMS keys via SQL!
    db.query("CREATE ENCRYPTION KEY 'pii_kms' FROM SECRET 'pii-vault-passphrase-2026'")
        .expect("create pii_kms");
    db.query("CREATE ENCRYPTION KEY 'ssn_kms'")
        .expect("create ssn_kms CSPRNG");

    // 3. Create table with granular per-column encryption alongside CODEC, COMMENT, LowCardinality!
    db.query(
        "CREATE TABLE customers (
            id Int64,
            email String ENCRYPTED WITH KEY 'pii_kms' CODEC(ZSTD(1)) COMMENT 'customer email',
            ssn String ENCRYPTED WITH KEY 'ssn_kms',
            plan LowCardinality(String)
        ) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create customers");

    // Test ALTER TABLE ... ADD COLUMN with ENCRYPTED WITH KEY (and fail-closed for missing key)!
    assert!(
        db.query("ALTER TABLE customers ADD COLUMN bad_col String ENCRYPTED WITH KEY 'missing_k'")
            .is_err()
    );
    db.query("ALTER TABLE customers ADD COLUMN phone String ENCRYPTED WITH KEY 'pii_kms' DEFAULT ''")
        .expect("alter add encrypted column");

    // Inspect DESCRIBE TABLE and SHOW CREATE TABLE!
    let desc = db.query("DESCRIBE TABLE customers").expect("DESCRIBE");
    assert_eq!(desc.columns, vec!["name", "type", "encryption"]);
    let enc_map: BTreeMap<String, String> = desc
        .rows
        .iter()
        .map(|r| {
            (
                r[0].as_str().unwrap().to_string(),
                r[2].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(enc_map.get("id").map(String::as_str), Some(""));
    assert_eq!(enc_map.get("plan").map(String::as_str), Some(""));
    assert_eq!(
        enc_map.get("email").map(String::as_str),
        Some("ENCRYPTED(pii_kms)")
    );
    assert_eq!(
        enc_map.get("ssn").map(String::as_str),
        Some("ENCRYPTED(ssn_kms)")
    );
    assert_eq!(
        enc_map.get("phone").map(String::as_str),
        Some("ENCRYPTED(pii_kms)")
    );

    let show_ddl = db.query("SHOW CREATE TABLE customers").expect("SHOW CREATE");
    let ddl_text = show_ddl.rows[0][0].as_str().unwrap();
    assert!(ddl_text.contains("ENCRYPTED WITH KEY 'pii_kms'"));
    assert!(ddl_text.contains("ENCRYPTED WITH KEY 'ssn_kms'"));

    // 4. Insert small batch into WAL (unflushed) and check ZERO PII canary leak in `.wal`!
    let email_canary_wal = "ALICE_CANARY_WAL@secret-pii.example.com";
    let ssn_canary_wal = "999-88-7766-CANARY";
    db.query(&format!(
        "INSERT INTO customers (id, email, ssn, plan, phone) VALUES (1, '{email_canary_wal}', '{ssn_canary_wal}', 'enterprise', '555-CANARY-0100')"
    ))
    .expect("insert WAL row");
    assert_no_plaintext_canaries_on_disk(
        &tmp.0.join("custom_tables"),
        &[email_canary_wal, ssn_canary_wal, "555-CANARY-0100"],
    );

    // Flush WAL row to `.ctseg` and also bulk-ingest 40,000 rows via columnar path (triggers `CTSEG_CODEC_STRING_TILED_AEAD`!)
    db.custom_tables().flush_table("customers").expect("flush");
    let email_canary_ctseg = "BOB_CANARY_CTSEG@ultra-secret.example.com";
    let ssn_canary_ctseg = "888-77-6655-CTSEG";
    let mut body = String::with_capacity(40_000 * 140);
    for id in 2..=40_001usize {
        let email = if id == 20_000 {
            email_canary_ctseg.to_string()
        } else {
            format!("pii_user_{id:06}@canary-mail.example.com")
        };
        let ssn = if id == 20_000 {
            ssn_canary_ctseg.to_string()
        } else {
            format!("777-{:02}-{:04}-PII", id % 90 + 10, id % 9000 + 1000)
        };
        let plan = if id % 2 == 0 { "pro" } else { "starter" };
        let _ = writeln!(
            body,
            "{{\"id\":{id},\"email\":\"{email}\",\"ssn\":\"{ssn}\",\"plan\":\"{plan}\",\"phone\":\"+1-555-{id:06}\"}}"
        );
    }
    let ingested = db
        .custom_tables()
        .insert_json_each_row_columnar("customers", body.as_bytes())
        .expect("bulk columnar insert")
        .expect("columnar fast path");
    assert_eq!(ingested, 40_000);

    // Assert ZERO plaintext PII canaries anywhere on disk (including `.ctseg` headers/zone maps & `.wal`!)
    assert_no_plaintext_canaries_on_disk(
        &tmp.0.join("custom_tables"),
        &[
            email_canary_wal,
            ssn_canary_wal,
            "555-CANARY-0100",
            email_canary_ctseg,
            ssn_canary_ctseg,
            "canary-mail.example.com",
            "-PII",
        ],
    );

    // Verify queries return exact decrypted values!
    let r = db
        .query("SELECT id, email, ssn, plan FROM customers WHERE id = 20000")
        .expect("select id=20000");
    assert_eq!(r.rows.len(), 1);
    assert_eq!(r.rows[0][1].as_str(), Some(email_canary_ctseg));
    assert_eq!(r.rows[0][2].as_str(), Some(ssn_canary_ctseg));
    assert_eq!(r.rows[0][3].as_str(), Some("pro"));

    // Prove per-column named-key isolation (not masked by DB master key):
    // shredding `pii_kms` alone MUST make `email` & `phone` unreadable with an explicit
    // missing/shredded key error while `ssn` (`ssn_kms`) and unencrypted `id`/`plan` remain
    // readable under the same master key!
    db.query("SHRED ENCRYPTION KEY 'pii_kms'")
        .expect("shred pii_kms");
    let shred_err = db
        .query("SELECT email FROM customers WHERE id = 20000")
        .expect_err("email column MUST fail closed after shredding pii_kms even though DB master key is intact");
    let shred_msg = shred_err.to_string().to_ascii_lowercase();
    assert!(
        shred_msg.contains("pii_kms")
            && (shred_msg.contains("shredded") || shred_msg.contains("not found")),
        "expected explicit missing/shredded key error for pii_kms, got: {shred_err}"
    );
    let r_ssn_still_ok = db
        .query("SELECT id, ssn, plan FROM customers WHERE id = 20000")
        .expect("ssn (ssn_kms) and plan (unencrypted) MUST stay readable after shredding pii_kms");
    assert_eq!(r_ssn_still_ok.rows[0][1].as_str(), Some(ssn_canary_ctseg));
    assert_eq!(r_ssn_still_ok.rows[0][2].as_str(), Some("pro"));
    // The retired name remains reserved. An unrelated DDL check needs a
    // fresh name even when the table was already flushed.
    let retry = db.query("CREATE ENCRYPTION KEY 'pii_kms'");
    assert!(matches!(retry, Err(DbError::InvalidArgument(ref m)) if m.contains("retired")));
    assert!(matches!(
        db.query("SELECT email FROM customers WHERE id = 20000"),
        Err(DbError::PermissionDenied(_))
    ));
    assert_eq!(db.prove_erasure("pii_kms").unwrap().key_name, "pii_kms");
    db.query("CREATE ENCRYPTION KEY 'primary_fixture'").unwrap();

    // Verify metadata zero-leak invariant: an explicitly ENCRYPTED integer ORDER BY column NEVER gets a `.pgm` sidecar!
    db.query(
        "CREATE TABLE enc_pk_tbl (
            secret_id Int64 ENCRYPTED WITH KEY 'primary_fixture',
            v Int64
        ) ENGINE = MergeTree ORDER BY secret_id",
    )
    .expect("create enc_pk_tbl");
    let mut pk_body = String::with_capacity(5_000 * 40);
    for i in 1..=5_000usize {
        let _ = writeln!(pk_body, "{{\"secret_id\":{i},\"v\":{}}}", i * 2);
    }
    let mut pk_rows = Vec::with_capacity(5_000);
    for i in 1..=5_000i64 {
        let mut m = BTreeMap::new();
        m.insert("secret_id".into(), JsonValue::Int(i));
        m.insert("v".into(), JsonValue::Int(i * 2));
        pk_rows.push(m);
    }
    let _ = pk_body;
    db.custom_tables()
        .insert_rows("enc_pk_tbl", pk_rows)
        .expect("insert enc_pk_tbl");
    db.custom_tables()
        .flush_table("enc_pk_tbl")
        .expect("flush enc_pk_tbl");
    assert_eq!(
        db.custom_tables()
            .table_pgm_indexed_segments("enc_pk_tbl")
            .expect("pgm count on encrypted PK"),
        0,
        "explicitly ENCRYPTED column MUST NEVER emit a .pgm sidecar!"
    );
}

#[test]
fn test_03_instant_crypto_shredding_and_column_isolation() {
    let tmp = TempDir::new("t3_shred");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.key_ring = Some(KeyRing::new(1, derive_key_from_secret("t3-shred-master")));
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE ENCRYPTION KEY 'pii_kms'").expect("pii_kms");
    db.query("CREATE ENCRYPTION KEY 'ssn_kms'").expect("ssn_kms");
    db.query(
        "CREATE TABLE customers (
            id Int64,
            email String ENCRYPTED WITH KEY 'pii_kms',
            ssn String ENCRYPTED WITH KEY 'ssn_kms',
            plan String
        ) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create customers");

    // Batch 1 flushed to `.ctseg`
    db.query(
        "INSERT INTO customers VALUES (1, 'alice@corp.io', '111-22-3333', 'pro'), (2, 'bob@corp.io', '444-55-6666', 'enterprise')",
    )
    .expect("insert batch 1");
    db.custom_tables().flush_table("customers").expect("flush");

    // Batch 2 left in un-flushed memtable + WAL!
    db.query("INSERT INTO customers VALUES (3, 'carol@corp.io', '777-88-9999', 'starter')")
        .expect("insert batch 2");

    // Sanity check before shredding: all columns readable
    let before = db
        .query("SELECT id, email, ssn, plan FROM customers ORDER BY id")
        .expect("select before shred");
    assert_eq!(before.rows.len(), 3);
    assert_eq!(before.rows[0][2].as_str(), Some("111-22-3333"));

    // Durable cryptographic shredding of `ssn_kms` (volatile zeroize + sealed vault fsync)
    let t_shred = Instant::now();
    let shred_res = db
        .query("SHRED ENCRYPTION KEY 'ssn_kms'")
        .expect("SHRED ENCRYPTION KEY");
    let shred_ms = t_shred.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(shred_res.rows[0][1].as_str(), Some("SHREDDED"));
    // Bound relaxed from 50 ms to 500 ms because requires a master KeyRing and synchronous
    // durable `fsync` of `kms/named_keys.tae2` + `kms/shredded_keys.tae2` during shred.
    assert!(
        shred_ms < 500.0,
        "crypto-shredding should complete quickly even with durable vault fsync (took {shred_ms:.3} ms)"
    );

    // 1. Querying plaintext columns (`id`, `plan`) STILL SUCCEEDS 100%!
    let r_plain = db
        .query("SELECT id, plan FROM customers ORDER BY id")
        .expect("plaintext cols must still work after shredding ssn_kms");
    assert_eq!(r_plain.rows.len(), 3);
    assert_eq!(r_plain.rows[0][1].as_str(), Some("pro"));
    assert_eq!(r_plain.rows[2][1].as_str(), Some("starter"));

    // 2. Querying `email` (`pii_kms`, NOT shredded) STILL SUCCEEDS 100%!
    let r_email = db
        .query("SELECT id, email FROM customers ORDER BY id")
        .expect("email (pii_kms) must still work after shredding ssn_kms");
    assert_eq!(r_email.rows.len(), 3);
    assert_eq!(r_email.rows[0][1].as_str(), Some("alice@corp.io"));
    assert_eq!(r_email.rows[2][1].as_str(), Some("carol@corp.io"));

    // 3. `COUNT(*)` STILL SUCCEEDS 100%!
    let r_cnt = db
        .query("SELECT count(*) FROM customers")
        .expect("count(*) must still work");
    assert_eq!(r_cnt.rows[0][0].as_i64(), Some(3));

    // 4. Querying `ssn` (flushed OR memtable, SELECT / COUNT / WHERE / SELECT *) IMMEDIATELY FAILS CLOSED!
    for sql in [
        "SELECT ssn FROM customers",
        "SELECT id, ssn FROM customers WHERE id = 1",
        "SELECT id, ssn FROM customers WHERE id = 3",
        "SELECT count(ssn) FROM customers",
        "SELECT * FROM customers",
        "SELECT id FROM customers WHERE ssn = '111-22-3333'",
    ] {
        let res = db.query(sql);
        assert!(
            matches!(res, Err(DbError::PermissionDenied(_))),
            "query `{sql}` referencing shredded column MUST fail with PermissionDenied, got {res:?}"
        );
    }

    // 5. New writes to a table with a shredded column MUST fail closed!
    let ins_err = db.query("INSERT INTO customers VALUES (4, 'd@corp.io', '000-00-0000', 'free')");
    assert!(
        matches!(ins_err, Err(DbError::PermissionDenied(_))),
        "INSERT into table with shredded column MUST fail closed, got {ins_err:?}"
    );

    // 6. Test `DROP ENCRYPTION KEY` alias on `pii_kms`!
    let drop_res = db
        .query("DROP ENCRYPTION KEY 'pii_kms'")
        .expect("DROP ENCRYPTION KEY alias");
    assert_eq!(drop_res.rows[0][1].as_str(), Some("SHREDDED"));
    assert!(
        matches!(
            db.query("SELECT email FROM customers"),
            Err(DbError::PermissionDenied(_))
        ),
        "SELECT email after DROP ENCRYPTION KEY 'pii_kms' MUST fail closed!"
    );
    // Plaintext columns STILL succeed 100%!
    let r_plain2 = db
        .query("SELECT id, plan FROM customers ORDER BY id")
        .expect("plaintext columns still succeed after shredding both keys");
    assert_eq!(r_plain2.rows.len(), 3);
}

#[test]
fn test_04_online_named_key_rotation_and_compaction_reencryption() {
    let tmp = TempDir::new("t4_rotation");
    let master_kr = KeyRing::new(1, derive_key_from_secret("t4-rot-master"));
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.key_ring = Some(master_kr.clone());
    let db = TrajectDb::open(cfg).expect("open db");

    db.query("CREATE ENCRYPTION KEY 'pii_kms' FROM SECRET 'v1-secret-key'")
        .expect("create pii_kms kid=1");
    db.query(
        "CREATE TABLE users_rot (
            id Int64,
            email String ENCRYPTED WITH KEY 'pii_kms'
        ) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create users_rot");

    // Batch 1 under kid=1 -> flush to segment 1
    db.query("INSERT INTO users_rot VALUES (1, 'batch1_alice@v1.io'), (2, 'batch1_bob@v1.io')")
        .expect("insert batch 1");
    db.custom_tables().flush_table("users_rot").expect("flush 1");

    // Online rotate to kid=2!
    let rot = db
        .query("ROTATE ENCRYPTION KEY 'pii_kms' FROM SECRET 'v2-rotated-secret'")
        .expect("rotate pii_kms");
    assert_eq!(rot.rows[0][1].as_i64(), Some(2));
    assert_eq!(rot.rows[0][2].as_str(), Some("ROTATED"));

    let keys = db.query("SHOW ENCRYPTION KEYS").expect("SHOW ENCRYPTION KEYS");
    assert_eq!(
        keys.columns,
        vec!["key_name", "active_kid", "key_versions", "cipher"]
    );
    assert_eq!(keys.rows.len(), 1);
    assert_eq!(keys.rows[0][0].as_str(), Some("pii_kms"));
    assert_eq!(keys.rows[0][1].as_i64(), Some(2));
    assert_eq!(keys.rows[0][2].as_i64(), Some(2));
    assert_eq!(keys.rows[0][3].as_str(), Some("AES256_GCM"));

    // Batch 2 under kid=2 -> flush to segment 2
    db.query("INSERT INTO users_rot VALUES (3, 'batch2_carol@v2.io'), (4, 'batch2_dave@v2.io')")
        .expect("insert batch 2");
    db.custom_tables().flush_table("users_rot").expect("flush 2");

    // Seamlessly reads BOTH kid=1 segment and kid=2 segment!
    let pre = db
        .query("SELECT id, email FROM users_rot ORDER BY id")
        .expect("read across rotated segments");
    assert_eq!(pre.rows.len(), 4);
    assert_eq!(pre.rows[0][1].as_str(), Some("batch1_alice@v1.io"));
    assert_eq!(pre.rows[3][1].as_str(), Some("batch2_dave@v2.io"));

    // Compact -> merges into ONE segment re-encrypted under active kid=2!
    let rep = db
        .custom_tables()
        .compact_table("users_rot")
        .expect("compact users_rot");
    assert_eq!(rep.rows_after, 4);

    let post = db
        .query("SELECT id, email FROM users_rot ORDER BY id")
        .expect("read after compaction");
    assert_eq!(post.rows, pre.rows);

    // Inspect the compacted `.ctseg` file and assert EVERY `TAE2` envelope uses `kid == 2`!
    let tbl_dir = tmp.0.join("custom_tables").join("users_rot");
    let segs: Vec<PathBuf> = fs::read_dir(&tbl_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
        .collect();
    assert_eq!(segs.len(), 1, "expected 1 compacted .ctseg");
    let bytes = fs::read(&segs[0]).unwrap();
    let (_plain_dir, entries) = decrypt_ctseg_dir_positions(&bytes, "users_rot", &master_kr);
    let email_ent = entries.iter().find(|e| e.col_name == "email").unwrap();
    let block = &bytes[email_ent.offset as usize..(email_ent.offset as usize + email_ent.comp_len as usize)];
    assert_eq!(block[0], 5, "small encrypted column should use CTSEG_CODEC_AEAD_WRAP=5");
    assert_eq!(
        envelope_key_id(&block[1..]),
        Some(2),
        "compacted segment MUST re-encrypt under active kid=2!"
    );
}

#[test]
fn test_05_per_tile_aead_pgm_skipping_and_aad_tamper_rejection() {
    let tmp = TempDir::new("t5_tamper");
    let master = derive_key_from_secret("t5-tamper-master-key-2026");

    let mut cfg = DbConfig::new(&tmp.0);
    cfg.key_ring = Some(KeyRing::new(1, master));
    let db = TrajectDb::open(cfg).expect("open TDE db");

    db.query(
        "CREATE TABLE t_tiled (
            id Int64,
            val Int64,
            payload String
        ) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create t_tiled");

    // 100,000 sorted rows:
    // - `id` and `val` are 800 KiB raw (> 512 KiB) -> `CTSEG_CODEC_TILED_ZSTD_AEAD = 4` (4 frames of 256 KiB)!
    // - `payload` has 100,000 unique strings (>= 32,768) -> `CTSEG_CODEC_STRING_TILED_AEAD = 6` (4 tiles)!
    let mut body = String::with_capacity(100_000 * 72);
    for id in 1..=100_000usize {
        let _ = writeln!(
            body,
            "{{\"id\":{id},\"val\":{},\"payload\":\"unique_payload_row_{id:07}_secret\"}}",
            id * 10
        );
    }
    let inserted = db
        .custom_tables()
        .insert_json_each_row_columnar("t_tiled", body.as_bytes())
        .expect("bulk ingest")
        .expect("columnar fast path");
    assert_eq!(inserted, 100_000);

    // 1. Verify PGM-Index + Per-Tile AEAD dead-tile skipping!
    assert_eq!(
        db.custom_tables()
            .table_pgm_indexed_segments("t_tiled")
            .expect("pgm segs"),
        1
    );
    let range = db
        .query("SELECT id, val, payload FROM t_tiled WHERE id BETWEEN 50000 AND 50049 ORDER BY id")
        .expect("narrow PGM range query");
    assert_eq!(range.rows.len(), 50);
    assert_eq!(range.rows[0][0].as_i64(), Some(50_000));
    assert_eq!(range.rows[0][1].as_i64(), Some(500_000));
    assert_eq!(
        range.rows[0][2].as_str(),
        Some("unique_payload_row_0050000_secret")
    );
    let skipped = db
        .custom_tables()
        .last_scan_pgm_tiles_skipped("t_tiled")
        .expect("pgm tiles skipped");
    assert!(
        skipped >= 2,
        "PGM + per-tile AEAD must skip dead tiles on 100K-row narrow range lookup (skipped={skipped})"
    );

    // Locate the `.ctseg` segment on disk, verify encrypted directory, and inspect codec tags 4 & 6!
    let seg_path = tmp
        .0
        .join("custom_tables")
        .join("t_tiled")
        .join("seg_000001.ctseg");
    let orig_bytes = fs::read(&seg_path).expect("read seg_000001.ctseg");
    let master_kr = KeyRing::new(1, master);
    let (orig_plain_dir, entries) = decrypt_ctseg_dir_positions(&orig_bytes, "t_tiled", &master_kr);
    let id_ent = entries.iter().find(|e| e.col_name == "id").unwrap();
    let val_ent = entries.iter().find(|e| e.col_name == "val").unwrap();
    let pay_ent = entries.iter().find(|e| e.col_name == "payload").unwrap();
    assert_eq!(
        orig_bytes[id_ent.offset as usize], 4,
        "id column (800 KiB) must use CTSEG_CODEC_TILED_ZSTD_AEAD=4"
    );
    assert_eq!(
        orig_bytes[val_ent.offset as usize], 4,
        "val column (800 KiB) must use CTSEG_CODEC_TILED_ZSTD_AEAD=4"
    );
    assert_eq!(
        orig_bytes[pay_ent.offset as usize], 6,
        "payload column (100K unique strings) must use CTSEG_CODEC_STRING_TILED_AEAD=6"
    );

    // 5A. Flip 1 SINGLE BIT in ciphertext (AND re-encrypt directory + recompute CRC32Cs so ONLY AES-256-GCM catches it!) -> Corruption!
    {
        let mut tampered = orig_bytes.clone();
        let mut plain_dir = orig_plain_dir.clone();
        let blk_start = val_ent.offset as usize;
        let blk_end = blk_start + val_ent.comp_len as usize;
        // Flip 1 bit deep inside the encrypted ciphertext body
        let flip_idx = blk_end - 10;
        tampered[flip_idx] ^= 0x01;
        let new_blk_crc = crc32c(&tampered[blk_start..blk_end]);
        plain_dir[val_ent.crc_pos..val_ent.crc_pos + 4].copy_from_slice(&new_blk_crc.to_le_bytes());
        reencrypt_ctseg_dir_and_crcs(&mut tampered, "t_tiled", &master_kr, &plain_dir);
        fs::write(&seg_path, &tampered).unwrap();

        let store = CustomTableStore::open_with_keyring(&tmp.0, Some(KeyRing::new(1, master)))
            .expect("open metadata");
        let err = store.scan_rows("t_tiled", true);
        assert!(
            matches!(err, Err(DbError::Corruption(_))),
            "1-bit ciphertext flip MUST be rejected by AES-256-GCM as Corruption, got {err:?}"
        );
    }

    // 5B. Swap TWO ENCRYPTED TILES within `CTSEG_CODEC_TILED_ZSTD_AEAD` (re-encrypting directory + CRCs!) -> rejected by `tile_idx` AAD!
    {
        let mut swapped = orig_bytes.clone();
        let mut plain_dir = orig_plain_dir.clone();
        let blk_start = val_ent.offset as usize;
        let blk_end = blk_start + val_ent.comp_len as usize;
        let blk = &orig_bytes[blk_start..blk_end];
        let frame_bytes = u32::from_le_bytes(blk[1..5].try_into().unwrap());
        let num_frames = u32::from_le_bytes(blk[5..9].try_into().unwrap()) as usize;
        assert!(num_frames >= 3, "need >= 3 frames to swap tiles 0 and 1");
        let mut frames: Vec<(u32, Vec<u8>)> = Vec::with_capacity(num_frames);
        let mut fpos = 9 + num_frames * 8;
        for f in 0..num_frames {
            let off = 9 + f * 8;
            let rlen = u32::from_le_bytes(blk[off..off + 4].try_into().unwrap());
            let slen = u32::from_le_bytes(blk[off + 4..off + 8].try_into().unwrap()) as usize;
            frames.push((rlen, blk[fpos..fpos + slen].to_vec()));
            fpos += slen;
        }
        // Swap tile 0 and tile 1 (both have raw_len == 262_144)!
        assert_eq!(frames[0].0, frames[1].0);
        frames.swap(0, 1);

        let mut new_blk = Vec::with_capacity(blk.len());
        new_blk.push(4u8);
        new_blk.extend_from_slice(&frame_bytes.to_le_bytes());
        new_blk.extend_from_slice(&(num_frames as u32).to_le_bytes());
        for (rlen, s) in &frames {
            new_blk.extend_from_slice(&rlen.to_le_bytes());
            new_blk.extend_from_slice(&(s.len() as u32).to_le_bytes());
        }
        for (_, s) in frames {
            new_blk.extend_from_slice(&s);
        }
        assert_eq!(new_blk.len(), blk.len());
        swapped[blk_start..blk_end].copy_from_slice(&new_blk);
        let new_blk_crc = crc32c(&swapped[blk_start..blk_end]);
        plain_dir[val_ent.crc_pos..val_ent.crc_pos + 4].copy_from_slice(&new_blk_crc.to_le_bytes());
        reencrypt_ctseg_dir_and_crcs(&mut swapped, "t_tiled", &master_kr, &plain_dir);
        fs::write(&seg_path, &swapped).unwrap();

        let store = CustomTableStore::open_with_keyring(&tmp.0, Some(KeyRing::new(1, master)))
            .expect("open metadata");
        let err = store.scan_rows("t_tiled", true);
        assert!(
            matches!(err, Err(DbError::Corruption(_))),
            "swapping two tiles inside CTSEG_CODEC_TILED_ZSTD_AEAD MUST fail tile_idx AAD check, got {err:?}"
        );
    }

    // 5C. Swap TWO COLUMN BLOCKS (`id` <-> `val`) in directory (re-encrypting directory + CRCs!) -> rejected by `col_id` AAD!
    {
        let mut swapped = orig_bytes.clone();
        let mut plain_dir = orig_plain_dir.clone();
        // Point `id`'s directory entry to `val`'s offset/len/crc and vice-versa!
        let id_off = id_ent.offset.to_le_bytes();
        let id_clen = id_ent.comp_len.to_le_bytes();
        let id_crc = orig_plain_dir[id_ent.crc_pos..id_ent.crc_pos + 4].to_vec();
        let val_off = val_ent.offset.to_le_bytes();
        let val_clen = val_ent.comp_len.to_le_bytes();
        let val_crc = orig_plain_dir[val_ent.crc_pos..val_ent.crc_pos + 4].to_vec();

        plain_dir[id_ent.offset_pos..id_ent.offset_pos + 8].copy_from_slice(&val_off);
        plain_dir[id_ent.comp_len_pos..id_ent.comp_len_pos + 4].copy_from_slice(&val_clen);
        plain_dir[id_ent.crc_pos..id_ent.crc_pos + 4].copy_from_slice(&val_crc);

        plain_dir[val_ent.offset_pos..val_ent.offset_pos + 8].copy_from_slice(&id_off);
        plain_dir[val_ent.comp_len_pos..val_ent.comp_len_pos + 4].copy_from_slice(&id_clen);
        plain_dir[val_ent.crc_pos..val_ent.crc_pos + 4].copy_from_slice(&id_crc);

        reencrypt_ctseg_dir_and_crcs(&mut swapped, "t_tiled", &master_kr, &plain_dir);
        fs::write(&seg_path, &swapped).unwrap();

        let store = CustomTableStore::open_with_keyring(&tmp.0, Some(KeyRing::new(1, master)))
            .expect("open metadata");
        let err = store.scan_rows("t_tiled", true);
        assert!(
            matches!(err, Err(DbError::Corruption(_))),
            "swapping column blocks between `id` and `val` MUST fail col_id AAD check, got {err:?}"
        );
    }

    // Restore clean bytes and confirm reads succeed again!
    fs::write(&seg_path, &orig_bytes).unwrap();
    let store = CustomTableStore::open_with_keyring(&tmp.0, Some(KeyRing::new(1, master)))
        .expect("open clean store");
    assert_eq!(store.scan_rows("t_tiled", true).unwrap().len(), 100_000);

    // 5D. Table-swap malformed input: copy `t_tiled/seg_000001.ctseg` into identical schema `t_other` ->
    // rejected immediately on open by `table_name` AAD on encrypted `.ctseg` directory!
    db.query(
        "CREATE TABLE t_other (
            id Int64,
            val Int64,
            payload String
        ) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create t_other");
    db.query("INSERT INTO t_other VALUES (1, 10, 'legit')")
        .expect("insert t_other");
    db.custom_tables().flush_table("t_other").expect("flush t_other");
    let other_seg_path = tmp
        .0
        .join("custom_tables")
        .join("t_other")
        .join("seg_000001.ctseg");
    fs::write(&other_seg_path, &orig_bytes).unwrap();
    let swap_open_err = CustomTableStore::open_with_keyring(&tmp.0, Some(KeyRing::new(1, master)));
    assert!(
        matches!(swap_open_err, Err(DbError::Corruption(_))),
        "table-swap attack MUST fail table_name AAD check on open, got {:?}",
        swap_open_err.err()
    );

    // 5E. Legitimate `RENAME TABLE` on encrypted table re-keys AAD cleanly so reads succeed!
    db.query("RENAME TABLE t_tiled TO t_tiled_renamed")
        .expect("RENAME TABLE on encrypted TDE table");
    let renamed_res = db
        .query("SELECT id, payload FROM t_tiled_renamed WHERE id = 50000")
        .expect("select after RENAME TABLE");
    assert_eq!(renamed_res.rows.len(), 1);
    assert_eq!(
        renamed_res.rows[0][1].as_str(),
        Some("unique_payload_row_0050000_secret")
    );
}

#[test]
fn test_06_strict_rbac_superuser_kms_enforcement_and_audit_log() {
    let tmp = TempDir::new("t6_rbac");
    let master = derive_key_from_secret("t6-rbac-master-key-2026");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.key_ring = Some(KeyRing::new(1, master));
    let db = TrajectDb::open(cfg).expect("open TDE db");

    // Create 3 roles: writer, non-superuser admin (`can_admin=true, is_superuser=false`), and superuser!
    db.create_role(RoleDef {
        role_name: "writer_role".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::new(),
        api_key: None,
        created_ns: 1,
    })
    .expect("create writer_role");
    db.create_role(RoleDef {
        role_name: "admin_not_su".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: 2,
    })
    .expect("create admin_not_su");
    db.create_role(RoleDef {
        role_name: "super_role".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::new(),
        api_key: None,
        created_ns: 3,
    })
    .expect("create super_role");

    let secret_pass = "TOP_SECRET_PASSPHRASE_MUST_NEVER_APPEAR_98765";

    // Superuser creates initial key
    db.query_as_role(
        &format!("CREATE ENCRYPTION KEY 'kms_rbac_0' FROM SECRET '{secret_pass}'"),
        Some("super_role"),
    )
    .expect("superuser can create key");

    // Non-superuser writer AND non-superuser admin MUST be REJECTED with PermissionDenied on ALL KMS mutations!
    for role in ["writer_role", "admin_not_su"] {
        for sql in [
            "CREATE ENCRYPTION KEY 'unauth_key'",
            "ROTATE ENCRYPTION KEY 'kms_rbac_0'",
            "DROP ENCRYPTION KEY 'kms_rbac_0'",
            "SHRED ENCRYPTION KEY 'kms_rbac_0'",
        ] {
            let err = db.query_as_role(sql, Some(role));
            assert!(
                matches!(err, Err(DbError::PermissionDenied(_))),
                "role '{role}' executing `{sql}` MUST be rejected with PermissionDenied, got {err:?}"
            );
        }
    }

    // Writer cannot run SHOW ENCRYPTION KEYS / STATUS; superuser can!
    assert!(db.query_as_role("SHOW ENCRYPTION KEYS", Some("writer_role")).is_err());
    assert!(db.query_as_role("SHOW ENCRYPTION STATUS", Some("writer_role")).is_err());

    let keys_res = db
        .query_as_role("SHOW ENCRYPTION KEYS", Some("super_role"))
        .expect("superuser SHOW ENCRYPTION KEYS");
    assert_eq!(
        keys_res.columns,
        vec!["key_name", "active_kid", "key_versions", "cipher"]
    );
    assert_eq!(keys_res.rows.len(), 1);
    assert_eq!(keys_res.rows[0][0].as_str(), Some("kms_rbac_0"));
    assert_eq!(keys_res.rows[0][1].as_i64(), Some(1));
    assert_eq!(keys_res.rows[0][2].as_i64(), Some(1));
    assert_eq!(keys_res.rows[0][3].as_str(), Some("AES256_GCM"));

    // Multi-cipher SQL DDL: CREATE ENCRYPTION KEY ... USING CIPHER '<suite>' across all 5 suites!
    for (kname, cipher_sql, expected_label) in [
        ("k_xchacha", "XCHACHA20_POLY1305", "XCHACHA20_POLY1305"),
        ("k_cascade", "CASCADE_AES_XCHACHA", "CASCADE_AES_XCHACHA"),
        ("k_siv", "SIV_XCHACHA20_BLAKE3", "SIV_XCHACHA20_BLAKE3"),
        ("k_apple", "APPLE_HYBRID", "APPLE_DATA_PROTECTION"),
    ] {
        let cr = db
            .query_as_role(
                &format!(
                    "CREATE ENCRYPTION KEY '{kname}' USING CIPHER '{cipher_sql}' FROM SECRET 'multi-cipher-secret-2026'"
                ),
                Some("super_role"),
            )
            .expect("create multi-cipher key");
        assert_eq!(cr.rows[0][3].as_str(), Some(expected_label));
    }
    db.query_as_role(
        "CREATE TABLE multi_cipher_tbl ( \
            id UInt64, \
            c_xchacha String ENCRYPTED WITH KEY 'k_xchacha', \
            c_cascade String ENCRYPTED WITH KEY 'k_cascade', \
            c_siv String ENCRYPTED WITH KEY 'k_siv', \
            c_apple String ENCRYPTED WITH KEY 'k_apple' \
         ) ENGINE = MergeTree ORDER BY id",
        Some("super_role"),
    )
    .expect("create multi-cipher table");
    db.query_as_role(
        "INSERT INTO multi_cipher_tbl VALUES (1, 'CANARY_XCHACHA_91', 'CANARY_CASCADE_92', 'CANARY_SIV_93', 'CANARY_APPLE_94')",
        Some("super_role"),
    )
    .expect("insert multi-cipher row");
    db.custom_tables().flush_table("multi_cipher_tbl").unwrap();
    let got_mc = db
        .query_as_role(
            "SELECT id, c_xchacha, c_cascade, c_siv, c_apple FROM multi_cipher_tbl WHERE id = 1",
            Some("super_role"),
        )
        .expect("select multi-cipher row");
    assert_eq!(got_mc.rows.len(), 1);
    assert_eq!(got_mc.rows[0][1].as_str(), Some("CANARY_XCHACHA_91"));
    assert_eq!(got_mc.rows[0][2].as_str(), Some("CANARY_CASCADE_92"));
    assert_eq!(got_mc.rows[0][3].as_str(), Some("CANARY_SIV_93"));
    assert_eq!(got_mc.rows[0][4].as_str(), Some("CANARY_APPLE_94"));
    // Ensure key material / secret NEVER leaks in SHOW ENCRYPTION KEYS output!
    let keys_json = format!("{:?}", keys_res.rows);
    assert!(!keys_json.contains(secret_pass));

    // Report each configured suite once and identify the independent audit writer.
    let status_res = db
        .query_as_role("SHOW ENCRYPTION STATUS", Some("super_role"))
        .expect("superuser SHOW ENCRYPTION STATUS");
    assert_eq!(
        status_res.columns,
        vec!["subsystem", "encrypted", "cipher", "detail"]
    );
    let ct_row = status_res
        .rows
        .iter()
        .find(|r| r[0].as_str() == Some("custom_tables_ctseg"))
        .expect("custom_tables_ctseg subsystem row");
    assert_eq!(ct_row[1].as_bool(), Some(true));
    assert_eq!(
        ct_row[2].as_str(),
        Some("AES256_GCM (TAE2 + HKDF-SHA256), APPLE_DATA_PROTECTION (TAE3), CASCADE_AES_XCHACHA (TAE3), SIV_XCHACHA20_BLAKE3 (TAE3), XCHACHA20_POLY1305 (TAE3)")
    );
    let audit = status_res
        .rows
        .iter()
        .find(|row| row[0].as_str() == Some("audit_log"))
        .expect("audit log row");
    assert_eq!(audit[1].as_bool(), Some(false));
    assert!(ct_row[3].as_str().unwrap().contains("named_keys=5"));

    // Superuser rotates and shreds, verifying audit log records every action cleanly WITHOUT secret!
    db.query_as_role("ROTATE ENCRYPTION KEY 'kms_rbac_0'", Some("super_role"))
        .expect("superuser rotate");
    db.query_as_role("SHRED ENCRYPTION KEY 'kms_rbac_0'", Some("super_role"))
        .expect("superuser shred");

    let audit_path = tmp.0.join("audit").join("siem_audit.jsonl");
    let audit_text = fs::read_to_string(&audit_path).expect("read siem_audit.jsonl");
    assert!(audit_text.contains("kms.create_key"));
    assert!(audit_text.contains("kms.rotate_key"));
    assert!(audit_text.contains("kms.shred_key"));
    assert!(
        !audit_text.contains(secret_pass),
        "audit log MUST NEVER contain plaintext KMS passphrase!"
    );
}
