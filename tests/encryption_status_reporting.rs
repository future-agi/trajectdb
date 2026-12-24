//! Reporting tests use only synthetic, short-lived databases.
use std::path::PathBuf;
use trajectdb::crypto::aead::{CipherSuite, KeyRing};
use trajectdb::{DbConfig, TrajectDb};

struct Scratch(PathBuf);

impl Scratch {
    fn new(case: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tra104-{case}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pq_writer_and_plaintext_audit_have_distinct_status() {
    let dir = Scratch::new("pq");
    let mut cfg = DbConfig::new(&dir.0);
    let suite = CipherSuite::PqHybridMlKem768XChaCha20;
    cfg.key_ring = Some(KeyRing::new(1, [7; 32]).with_cipher_suite(suite));
    let db = TrajectDb::open(cfg).unwrap();
    let status = db.query("SHOW ENCRYPTION STATUS").unwrap();
    let row = |name: &str| {
        status
            .rows
            .iter()
            .find(|r| r[0].as_str() == Some(name))
            .unwrap()
    };
    assert_eq!(row("wal")[1].as_bool(), Some(true));
    assert!(row("wal")[2].as_str().unwrap().contains(suite.as_str()));
    assert!(row("wal")[2].as_str().unwrap().contains("TAE3"));
    for r in &status.rows {
        let label = r[2].as_str().unwrap();
        assert!(!label.contains("AES-256-GCM") && !label.contains("AES256_GCM"));
    }
    for name in [
        "audit_log",
        "nvme_disk_cache",
        "spill_temp_files",
        "raft_consensus",
    ] {
        assert_eq!(row(name)[1].as_bool(), Some(false), "{name}");
    }
    assert!(row("audit_log")[3].as_str().unwrap().contains("plaintext"));
}

#[test]
fn vault_only_writer_lists_named_suite_without_master() {
    let dir = Scratch::new("named");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    // SQL key creation requires a durable master. Exercise the embedded
    // custom-table vault directly, without enabling encryption on other stores.
    let vault = KeyRing::new_named_vault_only();
    vault
        .register_named_key_with_cipher("reporting", [8; 32], CipherSuite::XChaCha20Poly1305)
        .unwrap();
    db.custom_tables().set_key_ring(Some(vault));
    let status = db.query("SHOW ENCRYPTION STATUS").unwrap();
    let custom = status
        .rows
        .iter()
        .find(|r| r[0].as_str() == Some("custom_tables_ctseg"))
        .unwrap();
    assert_eq!(custom[1].as_bool(), Some(true));
    assert_eq!(custom[2].as_str(), Some("XCHACHA20_POLY1305 (TAE3)"));
    assert!(custom[3].as_str().unwrap().contains("named_keys=1"));
    assert!(
        status
            .rows
            .iter()
            .filter(|r| r[0].as_str() != Some("custom_tables_ctseg"))
            .all(|r| r[1].as_bool() == Some(false))
    );
}

#[test]
fn index_rows_follow_persisted_headers_across_writer_changes() {
    let dir = Scratch::new("indexes");
    let ring = KeyRing::new(2, [9; 32]).with_cipher_suite(CipherSuite::XChaCha20Poly1305);
    let mut cfg = DbConfig::new(&dir.0);
    cfg.key_ring = Some(ring.clone());
    cfg.query_spill_threshold_bytes = Some(16384);
    let db = TrajectDb::open(cfg).unwrap();
    db.ingest_span(trajectdb::Span {
        trace_id: trajectdb::TraceId([1; 16]),
        span_id: trajectdb::SpanId([2; 8]),
        name: "sample".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_000_000_100,
        ..Default::default()
    })
    .unwrap();
    db.sync_secondary_indexes();
    db.flush().unwrap();
    ring.set_cipher_suite(CipherSuite::Aes256Gcm).unwrap();
    let rows = db.encryption_status_rows();
    for name in ["fulltext_fst_tidx", "vector_indexes"] {
        let row = rows.iter().find(|r| r.0 == name).unwrap();
        assert!(row.1, "{row:?}");
        assert_eq!(row.2, "XCHACHA20_POLY1305 (TAE3)");
    }
    for name in [
        "wal",
        "spans_tseg",
        "eval_lsm_tsst",
        "merkle_dag_pak",
        "materialized_views",
        "dictionaries",
        "spill_temp_files",
    ] {
        let row = rows.iter().find(|r| r.0 == name).unwrap();
        assert!(row.1, "{row:?}");
        assert_eq!(row.2, "AES256_GCM (TAE2 + HKDF-SHA256)");
    }
}
