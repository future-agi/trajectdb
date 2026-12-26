//! Old-reader compatibility is a property of the files, not a round-trip through the current parser.
use std::{fs, path::Path};
use super::view_lww::{Fixture, Result, span};
use trajectdb::{codec::json, storage::materialized_views::MaterializedViewCatalog};

const CREATE: &str = "CREATE MATERIALIZED VIEW per_model ENGINE=AggregatingMergeTree() ORDER BY model AS SELECT model, countState() AS c FROM spans GROUP BY model";
fn inspect(dir: &Path, name: &str, frames: usize) -> Result {
    let bin = fs::read(dir.join(format!("{name}.bin")))?;
    assert_eq!(&bin[..4], b"TMVS");
    let wal = fs::read(dir.join(format!("{name}.wal")))?;
    assert_eq!(&wal[..8], b"TMVW\x01\0\0\0");
    let mut at = 8;
    let mut count = 0;
    while at < wal.len() {
        let size = u32::from_le_bytes(wal[at + 8..at + 12].try_into()?) as usize;
        at += 16;
        let payload = &wal[at..at + size];
        assert!(!payload.starts_with(b"MWD2"), "{name} incompatible frame");
        assert!(
            json::parse(std::str::from_utf8(payload)?)?
                .get("groups")
                .is_some()
        );
        at += size;
        count += 1;
    }
    assert_eq!(count, frames);
    assert_eq!(&bin[4..8], &2u32.to_le_bytes(), "{name}");
    Ok(())
}

#[test]
fn vacuum_then_delta() -> Result {
    let f = Fixture::new();
    let db = f.open(false, "")?;
    db.query(CREATE)?;
    for i in 1..4 {
        db.ingest_spans(vec![span(i, 1, 1., false)])?;
    }
    db.query("VACUUM")?;
    db.ingest_spans(vec![span(4, 1, 1., false)])?;
    drop(db);
    inspect(&f.path.join("local/mv_states"), "per_model", 1)?;
    let db = f.open(false, "")?;
    db.ingest_spans(vec![span(1, 2, 1., false), span(4, 2, 1., false)])?;
    assert_eq!(
        db.query("SELECT countMerge(c) FROM per_model")?.rows[0][0].as_i64(),
        Some(4)
    );
    Ok(())
}

#[test]
fn other_writers() -> Result {
    let f = Fixture::new();
    let db = f.open(false, "")?;
    let dir = f.path.join("local/mv_states");
    db.query(CREATE)?;
    db.ingest_spans(vec![span(1, 1, 1., false)])?;
    db.query("CREATE MATERIALIZED VIEW m TO mv_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model")?;
    db.query("CREATE MATERIALIZED VIEW s TO scores_t AS SELECT name, countState() AS c FROM scores GROUP BY name")?;
    db.query("CREATE TABLE events (k String) ENGINE=MergeTree ORDER BY k")?;
    db.query("CREATE MATERIALIZED VIEW v TO events_t AS SELECT k, countState() AS c FROM events GROUP BY k")?;
    db.mv_catalog().set_checkpoint_every(1);
    db.query("INSERT INTO events VALUES ('a')")?;
    db.ingest_score_json_as_role(&[json::parse(r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"a","name":"ok","version_ns":1,"value":1}"#)?], None)?;
    for name in ["m", "s", "v"] {
        assert_eq!(
            db.mv_catalog().query_mv_rows(name)?[0].values["c"].as_u64(),
            Some(1)
        );
        inspect(&dir, name, 0)?;
    }
    let cat = MaterializedViewCatalog::open(f.path.join("import"))?;
    cat.import_state_bytes(&db.mv_catalog().export_state_bytes()?)?;
    inspect(&f.path.join("import/mv_states"), "m", 0)?;
    Ok(())
}

#[test]
fn create_only() -> Result {
    let f = Fixture::new();
    f.open(false, "")?.query(CREATE)?;
    inspect(&f.path.join("local/mv_states"), "per_model", 0)
}

fn future(suffix: &str, version: u32) -> Result {
    let f = Fixture::new();
    let db = f.open(false, "")?;
    db.query(CREATE)?;
    drop(db);
    let root = f.path.join("local");
    let dir = root.join("mv_states");
    let path = dir.join(format!("per_model.{suffix}"));
    let mut bytes = fs::read(&path)?;
    bytes[4..8].copy_from_slice(&version.to_le_bytes());
    fs::write(&path, &bytes)?;
    let sst = dir.join("per_model.seen.99.sst");
    fs::write(&sst, b"future")?;
    let error = MaterializedViewCatalog::open(&root)
        .err()
        .map(|e| e.to_string());
    assert_eq!(fs::read(&path).ok(), Some(bytes));
    assert_eq!(fs::read(&sst).ok(), Some(b"future".to_vec()));
    assert!(
        error
            .as_ref()
            .is_some_and(|s| s.contains("newer TrajectDB")),
        "{error:?}"
    );
    Ok(())
}
#[test]
fn future_state() -> Result {
    future("bin", 4)
}
#[test]
fn future_wal() -> Result {
    future("wal", 2)
}

#[test]
fn interim_files_migrate_without_losing_seen_keys() -> Result {
    use trajectdb::codec::base64::base64_decode;
    use trajectdb::crypto::crc32c::crc32c;
    let f = Fixture::new();
    let db = f.open(false, "")?;
    db.query(CREATE)?;
    db.ingest_spans(vec![span(1, 1, 1., false)])?;
    drop(db);
    let dir = f.path.join("local/mv_states");
    let state = dir.join("per_model.bin");
    let wal = dir.join("per_model.wal");
    let mut bin = fs::read(&state)?;
    bin[4..8].copy_from_slice(&3u32.to_le_bytes());
    fs::write(state, bin)?;
    let mut bytes = fs::read(&wal)?;
    let delta = json::parse(std::str::from_utf8(&bytes[24..])?)?;
    let mut obj = delta.as_object().unwrap().clone();
    let seen = base64_decode(obj.remove("seen_records").unwrap().as_str().unwrap())?;
    let groups = json::JsonValue::Object(obj).to_canonical_string();
    let mut old = b"MWD2".to_vec();
    old.extend_from_slice(&(groups.len() as u32).to_le_bytes());
    old.extend_from_slice(groups.as_bytes());
    old.extend_from_slice(&seen);
    bytes.truncate(16);
    bytes.extend_from_slice(&(old.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&crc32c(&old).to_le_bytes());
    bytes.extend_from_slice(&old);
    fs::write(wal, bytes)?;
    let cat = MaterializedViewCatalog::open(f.path.join("local"))?;
    inspect(&dir, "per_model", 0)?;
    assert_eq!(cat.on_spans_ingested(&[span(1, 1, 1., false)])?, 0);
    assert_eq!(
        cat.query_mv_rows("per_model")?[0].values["c"].as_u64(),
        Some(1)
    );
    Ok(())
}

#[test]
fn encrypted_state_byte_change_stops_open() -> Result {
    use trajectdb::crypto::aead::KeyRing;
    let f = Fixture::new();
    let db = f.open(false, "")?;
    db.query(CREATE)?;
    let def = db.mv_catalog().get_mv("per_model")?.unwrap();
    let dir = f.path.join("kms");
    let key = KeyRing::new(1, [0x31; 32]);
    let cat = MaterializedViewCatalog::open_with_keyring(&dir, Some(key.clone()))?;
    cat.create_mv(def, false)?;
    cat.on_spans_ingested(&[span(1, 1, 1., false)])?;
    cat.flush()?;
    drop(cat);
    let cat = MaterializedViewCatalog::open_with_keyring(&dir, Some(key.clone()))?;
    assert_eq!(
        cat.query_mv_rows("per_model")?[0].values["c"].as_u64(),
        Some(1)
    );
    drop(cat);
    let state = dir.join("mv_states/per_model.bin");
    let mut bytes = fs::read(&state)?;
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&state, &bytes)?;
    assert!(MaterializedViewCatalog::open_with_keyring(&dir, Some(key)).is_err());
    assert_eq!(fs::read(state)?, bytes);
    Ok(())
}

#[test]
fn legacy_v1_checkpoint_keeps_groups() -> Result {
    let f = Fixture::new();
    let db = f.open(false, "")?;
    db.query(CREATE)?;
    db.ingest_spans(vec![span(1, 1, 1., false)])?;
    db.mv_catalog().flush()?;
    drop(db);
    let dir = f.path.join("local");
    let file = dir.join("mv_states/per_model.bin");
    let v2 = fs::read(&file)?;
    let mut payload = json::parse(std::str::from_utf8(&v2[28..])?)?
        .as_object()
        .unwrap()
        .clone();
    payload.remove("seen_sst_seq");
    payload.remove("seen_runs");
    payload.remove("erasure_aware");
    let payload = json::JsonValue::Object(payload).to_canonical_string();
    let mut legacy = b"TMVS\x01\0\0\0".to_vec();
    legacy.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    legacy.extend_from_slice(&trajectdb::crypto::crc32c::crc32c(payload.as_bytes()).to_le_bytes());
    legacy.extend_from_slice(payload.as_bytes());
    fs::write(file, legacy)?;
    let cat = MaterializedViewCatalog::open(&dir)?;
    assert_eq!(
        cat.query_mv_rows("per_model")?[0].values["c"].as_u64(),
        Some(1)
    );
    Ok(())
}
