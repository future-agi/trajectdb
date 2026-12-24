//! Regression test: `RESTORE PITR` via SQL path:
//! (a) 50+ ingest+FLUSH cycles: PITR to LSNs after cycles 10, 25, 40 succeeds with exact spans.
//! (b) Failing PITR into a pre-existing unlocked target leaves it byte-identical.
//! (c) `DELETE FROM spans` is WAL-logged: PITR after DELETE returns 0 deleted rows, PITR before returns them.
//! (d) SQL `RESTORE PITR` explicitly reports custom MergeTree table exclusion.
//! (h) After archive pruning, PITR to a target at or after the latest `pitr_base` replays the
//!     base plus the retained WAL tail (child process with a small archive cap).
//!
//! Uses only public APIs present on the pre-fix baseline.

use std::fs;
use std::path::PathBuf;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra60_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(idx: u64, user_id: &str, name: &str) -> Span {
    Span {
        trace_id: TraceId::from_hex(&format!("{:032x}", idx + 1)).unwrap(),
        span_id: SpanId::from_hex(&format!("{:016x}", idx + 1)).unwrap(),
        name: name.to_string(),
        user_id: user_id.to_string(),
        ..Default::default()
    }
}

#[test]
fn a_pitr_succeeds_after_50_flush_cycles_at_lsns_10_25_40() {
    let root = unique_dir("50flushes");
    let src_dir = root.join("src");
    let admin_dir = root.join("admin");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&admin_dir).unwrap();

    let mut cfg = DbConfig::new(&src_dir);
    cfg.copy_allowed_dir = Some(root.clone());
    let db = TrajectDb::open(cfg).expect("open src db");

    let mut lsn_by_cycle = Vec::new();
    for cycle in 1..=50u64 {
        let batch: Vec<Span> = (0..3)
            .map(|j| {
                let id = (cycle - 1) * 3 + j;
                make_span(id, &format!("u{cycle}"), &format!("cycle-{cycle}-span-{j}"))
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        db.query("FLUSH").unwrap();
        lsn_by_cycle.push(db.stats().unwrap().last_lsn);
    }

    for &cycle in &[10usize, 25usize, 40usize] {
        let target_lsn = lsn_by_cycle[cycle - 1];
        let dst_dir = root.join(format!("pitr_c{cycle}"));
        let sql = format!(
            "RESTORE PITR '{}' TO '{}' LSN {}",
            src_dir.display(),
            dst_dir.display(),
            target_lsn
        );
        db.query(&sql).unwrap_or_else(|e| {
            panic!("TRA-60 (a): RESTORE PITR after 50 flushes at cycle {cycle} (LSN {target_lsn}) failed: {e}")
        });

        let restored = TrajectDb::open(DbConfig::new(&dst_dir)).expect("open restored db");
        let qr = restored.query("SELECT COUNT(*) AS n FROM spans").unwrap();
        let count = qr.rows[0][0].as_i64().unwrap();
        assert_eq!(
            count,
            (cycle * 3) as i64,
            "TRA-60 (a): restored span count at cycle {cycle} must equal exact spans ingested up to LSN {target_lsn}"
        );
        // Verify a span from cycle+1 is absent and from cycle is present
        let qr_present = restored
            .query(&format!("SELECT COUNT(*) FROM spans WHERE user_id = 'u{cycle}'"))
            .unwrap();
        assert_eq!(qr_present.rows[0][0].as_i64().unwrap(), 3);
        let qr_future = restored
            .query(&format!(
                "SELECT COUNT(*) FROM spans WHERE user_id = 'u{}'",
                cycle + 1
            ))
            .unwrap();
        assert_eq!(qr_future.rows[0][0].as_i64().unwrap(), 0);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn b_failing_pitr_leaves_existing_unlocked_target_byte_identical() {
    let root = unique_dir("preserve_target");
    let src_dir = root.join("src");
    let target_dir = root.join("existing_target");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();

    let mut cfg = DbConfig::new(&src_dir);
    cfg.copy_allowed_dir = Some(root.clone());
    let db = TrajectDb::open(cfg).expect("open src db");
    db.ingest_spans(vec![make_span(1, "u1", "s1")]).unwrap();
    db.query("FLUSH").unwrap();
    let lsn = db.stats().unwrap().last_lsn;

    // Simulate pruned archive so PITR fails during WAL history validation.
    let archive_dir = src_dir.join("wal_archive");
    fs::create_dir_all(&archive_dir).unwrap();
    fs::write(archive_dir.join("ARCHIVE_PRUNED_LSN"), "999999\n").unwrap();

    // Seed pre-existing unlocked target directory with sentinel file.
    let keep_path = target_dir.join("keep");
    let sentinel = b"TRA-60-SENTINEL-MUST-SURVIVE-FAILED-PITR-BYTE-FOR-BYTE";
    fs::write(&keep_path, sentinel).unwrap();

    let sql = format!(
        "RESTORE PITR '{}' TO '{}' LSN {}",
        src_dir.display(),
        target_dir.display(),
        lsn
    );
    let err = db
        .query(&sql)
        .expect_err("PITR with pruned WAL history must fail");
    assert!(
        err.to_string().contains("PITR unavailable: WAL history pruned"),
        "expected pruned WAL error, got: {err}"
    );

    assert!(
        keep_path.exists(),
        "TRA-60 (b): failing RESTORE PITR must NOT wipe pre-existing target directory"
    );
    assert_eq!(
        fs::read(&keep_path).unwrap().as_slice(),
        sentinel,
        "TRA-60 (b): pre-existing target file must remain byte-identical after failed PITR"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn c_and_d_pitr_replays_span_deletes_and_reports_custom_table_exclusion() {
    let root = unique_dir("deletes_and_notice");
    let src_dir = root.join("src");
    fs::create_dir_all(&src_dir).unwrap();

    let mut cfg = DbConfig::new(&src_dir);
    cfg.copy_allowed_dir = Some(root.clone());
    let db = TrajectDb::open(cfg).expect("open src db");

    // Ingest spans for u1 and u2, then FLUSH.
    db.ingest_spans(vec![
        make_span(1, "u1", "u1-span-a"),
        make_span(2, "u1", "u1-span-b"),
        make_span(3, "u2", "u2-span-a"),
    ])
    .unwrap();
    db.query("FLUSH").unwrap();
    let lsn_before_delete = db.stats().unwrap().last_lsn;

    // Create a custom MergeTree table to verify (d) exclusion notice.
    db.query("CREATE TABLE t_custom (id UInt64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_custom VALUES (42)").unwrap();

    // Execute SQL DELETE FROM spans WHERE user_id = 'u1'
    db.query("DELETE FROM spans WHERE user_id = 'u1'").unwrap();

    // Ingest 1 more span after DELETE
    db.ingest_spans(vec![make_span(4, "u3", "u3-after-delete")])
        .unwrap();
    let lsn_after_delete = db.stats().unwrap().last_lsn;
    assert!(lsn_after_delete > lsn_before_delete);

    // 1. PITR to LSN AFTER DELETE: u1 must have 0 rows, u2 & u3 must be present!
    let dst_after = root.join("pitr_after_delete");
    let res_after = db
        .query(&format!(
            "RESTORE PITR '{}' TO '{}' LSN {}",
            src_dir.display(),
            dst_after.display(),
            lsn_after_delete
        ))
        .expect("PITR after DELETE must succeed");

    // Acceptance (d): RESTORE PITR reports custom MergeTree table exclusion in its output!
    assert_eq!(res_after.columns.get(3).map(String::as_str), Some("notes"));
    assert_eq!(
        res_after.columns.get(4).map(String::as_str),
        Some("excluded")
    );
    let notes_text = res_after.rows[0][3].as_str().unwrap_or("");
    let excluded_text = res_after.rows[0][4].as_str().unwrap_or("");
    assert!(
        notes_text.to_lowercase().contains("mergetree")
            && notes_text.to_lowercase().contains("custom")
            && excluded_text.to_lowercase().contains("custom"),
        "TRA-60 (d): RESTORE PITR result must report custom MergeTree table exclusion in notes/excluded, got cols={:?} rows={:?}",
        res_after.columns,
        res_after.rows
    );

    let db_after = TrajectDb::open(DbConfig::new(&dst_after)).unwrap();
    assert_eq!(
        db_after
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'u1'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        0,
        "TRA-60 (c): PITR after DELETE must return 0 u1 rows"
    );
    assert_eq!(
        db_after
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'u2'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        1
    );
    assert_eq!(
        db_after
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'u3'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        1
    );

    // 2. PITR to LSN JUST BEFORE DELETE: u1 rows MUST be restored, u3 absent!
    let dst_before = root.join("pitr_before_delete");
    db.query(&format!(
        "RESTORE PITR '{}' TO '{}' LSN {}",
        src_dir.display(),
        dst_before.display(),
        lsn_before_delete
    ))
    .expect("PITR before DELETE must succeed");

    let db_before = TrajectDb::open(DbConfig::new(&dst_before)).unwrap();
    assert_eq!(
        db_before
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'u1'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        2,
        "TRA-60 (c): PITR before DELETE must restore both u1 rows"
    );
    assert_eq!(
        db_before
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'u3'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap(),
        0
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn e_encrypted_sql_pitr_copies_kms_and_enforces_unlocked_keyring() {
    use std::sync::Arc;
    use trajectdb::crypto::aead::KeyRing;
    use trajectdb::security::enterprise::LocalKmsProvider;

    let root = unique_dir("encrypted_pitr");
    let src_dir = root.join("src");
    let dst_dir = root.join("dst");
    fs::create_dir_all(&src_dir).unwrap();

    let key = [0x5Au8; 32];
    let kms = Arc::new(LocalKmsProvider::from_master_key(key));

    let mut cfg = DbConfig::new(&src_dir);
    cfg.copy_allowed_dir = Some(root.clone());
    cfg.kms_provider = Some(kms.clone());
    let db = TrajectDb::open(cfg).expect("open encrypted src db");

    db.ingest_spans(vec![
        make_span(10, "enc-keep", "kept-span"),
        make_span(11, "enc-drop", "dropped-span"),
    ])
    .unwrap();
    db.flush().unwrap();
    db.query("DELETE FROM spans WHERE user_id = 'enc-drop'")
        .unwrap();
    let target_lsn = db.stats().unwrap().last_lsn;

    db.query(&format!(
        "RESTORE PITR '{}' TO '{}' LSN {}",
        src_dir.display(),
        dst_dir.display(),
        target_lsn
    ))
    .expect("SQL RESTORE PITR on encrypted DB must use active KeyRing");

    // Verify kms/ directory was copied into recovered target and reopen succeeds via KMS provider.
    assert!(
        dst_dir.join("kms").join("envelopes.json").is_file(),
        "PITR must copy kms/envelopes.json into target"
    );
    let mut rcfg = DbConfig::new(&dst_dir);
    rcfg.kms_provider = Some(kms);
    let restored = TrajectDb::open(rcfg).expect("open encrypted restored db");
    assert_eq!(
        restored
            .query("SELECT COUNT(*) FROM spans")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        restored
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'enc-keep'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );

    // Locked KeyRing (no master key) must be rejected cleanly without modifying a target directory.
    let locked_dst = root.join("locked_dst");
    let locked_ring = KeyRing::new_named_vault_only();
    let err = TrajectDb::restore_point_in_time_with_keyring(
        &src_dir,
        &locked_dst,
        target_lsn,
        Some(locked_ring),
    )
    .expect_err("locked KeyRing must be rejected");
    assert!(
        err.to_string().to_lowercase().contains("unlocked"),
        "expected unlocked key error, got: {err}"
    );
    assert!(!locked_dst.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn f_pitr_purges_secondary_indexes_and_isolates_rls_same_id_rows() {
    use std::collections::HashSet;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let root = unique_dir("sec_idx_rls");
    let src_dir = root.join("src");
    fs::create_dir_all(&src_dir).unwrap();

    let mut cfg = DbConfig::new(&src_dir);
    cfg.copy_allowed_dir = Some(root.clone());
    cfg.vector_dim = 4;
    let db = TrajectDb::open(cfg).expect("open src db");

    // Two spans sharing the same (trace_id, span_id) across distinct tenants plus a unique-text/vector span.
    let shared_tid = TraceId::from_hex("00000000000000000000000000000abc").unwrap();
    let shared_sid = SpanId::from_hex("0000000000000def").unwrap();

    let mut s_alpha = Span {
        trace_id: shared_tid,
        span_id: shared_sid,
        name: "shared-alpha".into(),
        user_id: "tenant_a".into(),
        output_text: "alphaspecial9911".into(),
        embedding: Some(vec![1.0, 0.0, 0.0, 0.0]),
        ..Default::default()
    };
    s_alpha.start_ns = 1_700_000_000_000_000_001;
    let mut s_beta = Span {
        trace_id: shared_tid,
        span_id: shared_sid,
        name: "shared-beta".into(),
        user_id: "tenant_b".into(),
        output_text: "betasurvivor4422".into(),
        embedding: Some(vec![0.0, 1.0, 0.0, 0.0]),
        ..Default::default()
    };
    s_beta.start_ns = 1_700_000_000_000_000_002;
    let mut s_extra = make_span(99, "tenant_a", "extra-alpha");
    s_extra.output_text = "deletedneedle7733".into();
    s_extra.embedding = Some(vec![1.0, 0.0, 0.0, 0.0]);

    db.ingest_spans(vec![s_alpha, s_beta, s_extra]).unwrap();
    db.flush().unwrap();

    // Create tenant_a RLS role and delete under tenant_a scope so only tenant_a's rows are removed.
    db.create_role(RoleDef {
        role_name: "role_a".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_a".into(),
        table_name: "spans".into(),
        role_name: "role_a".into(),
        filter_column: "user_id".into(),
        filter_value: "tenant_a".into(),
        created_ns: 1,
    })
    .unwrap();

    db.query_as_role("DELETE FROM spans WHERE name LIKE '%alpha%'", Some("role_a"))
        .unwrap();
    let target_lsn = db.stats().unwrap().last_lsn;

    let dst_dir = root.join("pitr_rls");
    db.query(&format!(
        "RESTORE PITR '{}' TO '{}' LSN {}",
        src_dir.display(),
        dst_dir.display(),
        target_lsn
    ))
    .expect("PITR after RLS DELETE must succeed");

    let mut rcfg = DbConfig::new(&dst_dir);
    rcfg.vector_dim = 4;
    let restored = TrajectDb::open(rcfg).unwrap();

    // tenant_b's row with the SAME (trace_id, span_id) MUST survive PITR!
    assert_eq!(
        restored
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'tenant_b'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1),
        "tenant_b row sharing (trace_id, span_id) must survive content-hashed DELETE_ROWS PITR"
    );
    assert_eq!(
        restored
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'tenant_a'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "tenant_a deleted rows must stay deleted after PITR"
    );

    // Secondary fulltext & vector indexes must NOT return deleted spans!
    let ft_deleted = restored.search_fulltext("deletedneedle7733", 10).unwrap();
    assert!(
        ft_deleted.is_empty(),
        "deleted span must not remain in fulltext secondary index after PITR: {ft_deleted:?}"
    );
    let ft_alpha = restored.search_fulltext("alphaspecial9911", 10).unwrap();
    assert!(
        ft_alpha.is_empty(),
        "deleted tenant_a span must not remain in fulltext index after PITR: {ft_alpha:?}"
    );
    let ft_beta = restored.search_fulltext("betasurvivor4422", 10).unwrap();
    assert_eq!(
        ft_beta.len(),
        1,
        "surviving tenant_b span must remain indexed in fulltext after PITR"
    );

    let vec_hits = restored.search_vector_raw(&[1.0, 0.0, 0.0, 0.0], 10).unwrap();
    assert!(
        vec_hits.iter().all(|h| h.span_id != SpanId::from_hex(&format!("{:016x}", 100)).unwrap()),
        "deleted span must not remain in vector secondary index after PITR: {vec_hits:?}"
    );
    assert_eq!(vec_hits.len(), 1);
    assert_eq!(vec_hits[0].span_id, shared_sid);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn g_pitr_replays_retention_expiry_and_enforces_wal_history_contracts() {
    use trajectdb::storage::tiering::RetentionPolicy;
    use trajectdb::storage::wal::{
        read_available_wal_history_up_to_with_keyring, read_wal_history_up_to,
    };

    let root = unique_dir("retention_and_wal_contracts");
    let src_dir = root.join("src");
    fs::create_dir_all(&src_dir).unwrap();

    let mut cfg = DbConfig::new(&src_dir);
    cfg.copy_allowed_dir = Some(root.clone());
    let db = TrajectDb::open(cfg).expect("open src db");

    // Ingest an old span and a fresh span into separate segments.
    let mut old_span = make_span(201, "old_user", "expired-span");
    old_span.start_ns = 1_000_000_000;
    old_span.end_ns = 1_000_001_000;
    db.ingest_spans(vec![old_span]).unwrap();
    db.flush().unwrap();

    let mut fresh_span = make_span(202, "fresh_user", "fresh-span");
    fresh_span.start_ns = 2_000_000_000_000_000_000;
    fresh_span.end_ns = 2_000_000_000_000_001_000;
    db.ingest_spans(vec![fresh_span]).unwrap();
    db.flush().unwrap();

    // Configure aggressive expiry retention and run APPLY RETENTION.
    db.set_retention_policy(RetentionPolicy {
        warm_after_secs: Some(10),
        cold_after_secs: Some(20),
        tape_after_secs: Some(30),
        expire_after_secs: Some(60),
        ..Default::default()
    })
    .unwrap();
    db.apply_retention(None, None, Some(2_000_000_000_000_000_000))
        .unwrap();
    let lsn_after_retention = db.stats().unwrap().last_lsn;

    // PITR to LSN after retention expiry must keep expired span absent and fresh span present!
    let dst_ret = root.join("pitr_after_retention");
    db.query(&format!(
        "RESTORE PITR '{}' TO '{}' LSN {}",
        src_dir.display(),
        dst_ret.display(),
        lsn_after_retention
    ))
    .expect("PITR after retention expiry must succeed");

    let restored = TrajectDb::open(DbConfig::new(&dst_ret)).unwrap();
    assert_eq!(
        restored
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'old_user'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "expired span deleted by APPLY RETENTION must stay absent after PITR"
    );
    assert_eq!(
        restored
            .query("SELECT COUNT(*) FROM spans WHERE user_id = 'fresh_user'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );

    // Target LSN beyond available WAL must fail closed.
    let dst_over = root.join("pitr_over_lsn");
    let err_over = TrajectDb::restore_pitr(&src_dir, &dst_over, lsn_after_retention + 100)
        .expect_err("target LSN beyond available WAL must fail");
    assert!(
        err_over.to_string().contains("exceeds available WAL"),
        "unexpected error: {err_over}"
    );
    assert!(!dst_over.exists());

    // Non-empty target directory must be refused before modifying contents.
    let non_empty = root.join("non_empty_target");
    fs::create_dir_all(&non_empty).unwrap();
    fs::write(non_empty.join("marker.txt"), b"keep-me").unwrap();
    let err_nonempty = TrajectDb::restore_pitr(&src_dir, &non_empty, lsn_after_retention)
        .expect_err("non-empty target must be rejected");
    assert!(
        err_nonempty.to_string().contains("new or empty directory"),
        "unexpected error: {err_nonempty}"
    );
    assert_eq!(fs::read(non_empty.join("marker.txt")).unwrap(), b"keep-me");

    // Verify `read_wal_history_up_to` rejects pruned archive while
    // `read_available_wal_history_up_to_with_keyring` explicitly inspects remaining records.
    let archive_dir = src_dir.join("wal_archive");
    fs::create_dir_all(&archive_dir).unwrap();
    fs::write(archive_dir.join("ARCHIVE_PRUNED_LSN"), "1\n").unwrap();
    let err_pruned = read_wal_history_up_to(&src_dir, lsn_after_retention)
        .expect_err("read_wal_history_up_to must reject pruned archive");
    assert!(
        err_pruned.to_string().contains("pruned"),
        "unexpected error: {err_pruned}"
    );
    let partial =
        read_available_wal_history_up_to_with_keyring(&src_dir, lsn_after_retention, None)
            .expect("explicit available WAL inspection must succeed even with pruned marker");
    assert!(!partial.is_empty());

    let _ = fs::remove_dir_all(&root);
}

/// Child entry point for `h_base_plus_tail_pitr_after_archive_pruning`. It runs only
/// when `TRA60_CHILD_ROOT` is set, in a child process started with a small
/// `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS`. The archive caps are process-wide environment
/// variables, so setting them in this multi-threaded test binary would change every other
/// PITR test running at the same time.
#[test]
fn pitr_restore_child_helper() {
    let Ok(root) = std::env::var("TRA60_CHILD_ROOT") else {
        return; // Normal test run: no-op.
    };
    let root = PathBuf::from(root);
    let src_dir = root.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let mut cfg = DbConfig::new(&src_dir);
    cfg.copy_allowed_dir = Some(root.clone());
    let db = TrajectDb::open(cfg).expect("open src db");

    // Every FLUSH archives one WAL segment. With a 4-segment cap, flushes 5..=8 each prune the
    // oldest archived segment and first replace `pitr_base` at that flush's LSN.
    let mut lsn_by_cycle = Vec::new();
    for cycle in 1..=8u64 {
        let batch: Vec<Span> = (0..3)
            .map(|j| {
                let id = (cycle - 1) * 3 + j;
                make_span(id, &format!("u{cycle}"), &format!("cycle-{cycle}-span-{j}"))
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        db.query("FLUSH").unwrap();
        lsn_by_cycle.push(db.stats().unwrap().last_lsn);
    }

    let archive_dir = src_dir.join("wal_archive");
    let pruned: u64 = fs::read_to_string(archive_dir.join("ARCHIVE_PRUNED_LSN"))
        .expect("a 4-segment archive cap must have pruned after 8 flushes")
        .trim()
        .parse()
        .unwrap();
    assert!(pruned > 0, "ARCHIVE_PRUNED_LSN must be positive after pruning");
    assert!(
        !archive_dir.join("wal_00000001.log").exists(),
        "the first WAL segment must have been pruned, so full replay from LSN 1 is impossible"
    );
    let err_full = trajectdb::storage::wal::read_wal_history_up_to(&src_dir, lsn_by_cycle[7])
        .expect_err("the complete-history reader must refuse a pruned archive");
    assert!(err_full.to_string().contains("pruned"), "unexpected error: {err_full}");
    let base_lsn: u64 = fs::read_to_string(src_dir.join("pitr_base").join("base.lsn"))
        .expect("a pruning flush must leave pitr_base/base.lsn")
        .trim()
        .parse()
        .unwrap();
    assert!(
        lsn_by_cycle[6] < base_lsn && base_lsn <= lsn_by_cycle[7],
        "pitr_base must come from the last pruning flush (base {base_lsn}, cycles 7/8 end at {}/{})",
        lsn_by_cycle[6],
        lsn_by_cycle[7]
    );

    // Two batches after the last flush exist only in the WAL tail after the base.
    db.ingest_spans((0..3).map(|j| make_span(100 + j, "tail-x", &format!("tail-x-{j}"))).collect())
        .unwrap();
    let lsn_x = db.stats().unwrap().last_lsn;
    db.ingest_spans((0..2).map(|j| make_span(200 + j, "tail-y", &format!("tail-y-{j}"))).collect())
        .unwrap();
    let lsn_y = db.stats().unwrap().last_lsn;
    assert!(base_lsn < lsn_x && lsn_x < lsn_y);

    let count = |db: &TrajectDb, sql: &str| -> i64 {
        db.query(sql).unwrap().rows[0][0].as_i64().unwrap()
    };
    for (tag, target_lsn, tail_x, tail_y) in [
        ("cycle8", lsn_by_cycle[7], 0i64, 0i64),
        ("tail_x", lsn_x, 3, 0),
        ("tail_y", lsn_y, 3, 2),
    ] {
        let dst_dir = root.join(format!("pitr_{tag}"));
        db.query(&format!(
            "RESTORE PITR '{}' TO '{}' LSN {}",
            src_dir.display(),
            dst_dir.display(),
            target_lsn
        ))
        .unwrap_or_else(|e| {
            panic!("TRA-60: base-plus-tail RESTORE PITR to {tag} (LSN {target_lsn}, base {base_lsn}) failed: {e}")
        });
        let restored = TrajectDb::open(DbConfig::new(&dst_dir)).expect("open restored db");
        assert_eq!(
            count(&restored, "SELECT COUNT(*) FROM spans"),
            24 + tail_x + tail_y,
            "TRA-60: {tag} must hold the 24 flushed spans from the base plus the replayed tail"
        );
        // Spans flushed before the first prune come only from the base copy.
        assert_eq!(count(&restored, "SELECT COUNT(*) FROM spans WHERE user_id = 'u1'"), 3);
        assert_eq!(count(&restored, "SELECT COUNT(*) FROM spans WHERE user_id = 'u8'"), 3);
        assert_eq!(
            count(&restored, "SELECT COUNT(*) FROM spans WHERE user_id = 'tail-x'"),
            tail_x
        );
        assert_eq!(
            count(&restored, "SELECT COUNT(*) FROM spans WHERE user_id = 'tail-y'"),
            tail_y
        );
        drop(restored);
    }
    drop(db);
    println!("TRA60_CHILD_OK");
}

/// After the archive prunes, RESTORE PITR must use the latest `pitr_base` plus the WAL after it
/// for targets at or after the base, with the exact span set. Runs in a child
/// process so the small archive cap applies to that process only.
#[test]
fn h_base_plus_tail_pitr_after_archive_pruning() {
    let root = unique_dir("base_plus_tail");
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::pitr_restore_child_helper"),
        None => "pitr_restore_child_helper".to_string(),
    };
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env("TRA60_CHILD_ROOT", &root)
        .env("TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS", "4")
        .env_remove("TRAJECTDB_WAL_ARCHIVE_MAX_BYTES")
        .output()
        .expect("spawn TRA-60 child test process");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // The marker proves the child ran the scenario; a filter that matched no test exits 0.
    assert!(
        out.status.success() && stdout.contains("TRA60_CHILD_OK"),
        "TRA-60 child failed ({}):\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        out.status
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn docs_state_one_shot_pitr_budget() {
    let pitr = include_str!("../docs/operations/backup-restore-pitr.md");
    assert!(!pitr.contains("fails closed until you restore from a full `BACKUP TO` snapshot"));
    assert!(!pitr.contains("within retention cap"));
    // The SQL statement returns five columns and passes the unlocked key ring.
    assert!(pitr.contains("`(target_dir, target_lsn, wal_replayed, notes, excluded)`"));
    assert!(!pitr.contains("`(target_dir, target_lsn, wal_replayed, notes)`"));
    assert!(!pitr.contains("calls the unkeyed API"));
    // The base-plus-tail fallback and its window are documented.
    assert!(pitr.contains("pitr_base"));
    let failure = include_str!("../docs/architecture/failure-model.md");
    assert!(failure.contains("pitr_base"));
    assert!(pitr.contains("not a sliding window"));
    assert!(pitr.contains("the default <data_dir>/backups rejects the source"));
    let best = include_str!("../docs/guides/best-practices.md");
    assert!(!best.contains("within that window"));
    // The retention window: plain PITR reaches back to the latest pruning flush, older targets
    // need BASE, and object-store-primary backups are not a BASE recovery path.
    assert!(best.contains("reaches back only to the most recent flush that could prune it"));
    assert!(best.contains("backup-restore-pitr.md#pitr-from-a-retained-backup"));
    assert!(pitr.contains("`RESTORE PITR ... BASE` is not a supported recovery path for its backups"));
    let deploy = include_str!("../docs/operations/production-deployment.md");
    assert!(!deploy.contains("configurable retention window"));
    let sql = include_str!("../docs/sql/statements-maintenance.md");
    assert!(!sql.contains("retention window"));
    let parity = include_str!("../docs/POSTGRES_CLICKHOUSE_PARITY.md");
    assert!(!parity.contains("retention cap;"));
}
